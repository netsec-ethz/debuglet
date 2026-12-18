// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 ETH Zurich

package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"github.com/soheilhy/cmux"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"

	"github.com/netsec-ethz/debuglet/internal/buildinfo"
	"github.com/netsec-ethz/debuglet/internal/configcheck"
	"github.com/netsec-ethz/debuglet/internal/daemonlog"
	"github.com/netsec-ethz/debuglet/internal/dispatcher"
	"github.com/netsec-ethz/debuglet/internal/dispatcher/config"
	"github.com/netsec-ethz/debuglet/internal/dispatcher/database"
	"github.com/netsec-ethz/debuglet/internal/dispatcher/enrollment"
	"github.com/netsec-ethz/debuglet/internal/dispatcher/payments"
	"github.com/netsec-ethz/debuglet/internal/dispatcher/transport/api"
	"github.com/netsec-ethz/debuglet/internal/dispatcher/transport/rpc"
	"github.com/netsec-ethz/debuglet/internal/ipmetadata"
	"github.com/netsec-ethz/debuglet/internal/ipmetadata/ris"
	"github.com/netsec-ethz/debuglet/internal/readiness"
	"github.com/netsec-ethz/debuglet/internal/sqlitedb"
	"github.com/netsec-ethz/debuglet/internal/storagecheck"
	"github.com/netsec-ethz/debuglet/internal/tlsfiles"

	"github.com/google/uuid"

	_ "modernc.org/sqlite"
)

func main() {
	version := flag.Bool("version", false, "Print build identity as JSON and exit")
	cfgPath := flag.String("config", "/etc/debuglet/dispatcher/dispatcher.toml", "Path to dispatcher configuration file")
	readyFile := flag.String("ready-file", "", "Publish startup record at an absent path in an owned private directory")
	grant := flag.String("grant-operator", "", "Give the account with this UUID the operator role in the configured database, then exit")
	revoke := flag.String("revoke-operator", "", "Return the account with this UUID to the ordinary role in the configured database, then exit")
	enroll := flag.String("enroll-executor", "", "Create a single-use enrollment token for this executor ID in the configured database, print it once, then exit")
	unenroll := flag.String("revoke-executor", "", "Delete the node credential enrolled for this executor ID in the configured database, then exit")
	bind := flag.String("bind-executor", "", "Bind this executor ID to the client certificate named by -bind-certificate in the configured database, then exit")
	bindCertificate := flag.String("bind-certificate", "", "With -bind-executor, the PEM client certificate issued for that executor by the authority in tls.ca_file")
	initDatabase := flag.String("init-database", "", "Create a new database at this path, then exit; its parent must be a private directory owned by this user")
	upgrade := flag.Bool("upgrade-database", false, "Apply the packaged migrations to the configured database, then exit. Stop the daemon and back the file up first")
	checkDatabase := flag.Bool("check-database", false, "Report whether the configured database is supported by this build, then exit; exit status 3 means it needs the upgrade, 4 that the upgrade drops recorded data")
	acceptDataLoss := flag.Bool("accept-data-loss", false, "With -upgrade-database, apply a migration that drops the recorded runs and their logs")
	recoverAccount := flag.String("recover-unmapped-account", "", "Issue a one-time recovery code for an independently verified credentialless account UUID, then exit")
	revokeRecovery := flag.String("revoke-account-recovery", "", "Revoke an unused administrator-issued recovery code for this account UUID, then exit")
	recoveryCase := flag.String("recovery-case", "", "Private support-case reference recording the administrator's independent ownership verification")
	recoveryOutput := flag.String("recovery-output", "", "Absent file in an owned mode-0700 directory for the one-time recovery code")
	buildASN := flag.String("build-asn-database", "", "Build the ASN database from RIPE RIS routing data and RIPE AS names, verify it and atomically replace this file with it, then exit; a running dispatcher picks it up within a minute")
	risMinPeers := flag.Int("ris-min-peers", ris.DefaultMinPeers, "With -build-asn-database, the number of RIS peers that must see a prefix and origin")
	risMaxAge := flag.Duration("ris-max-age", ris.DefaultMaxAge, "With -build-asn-database, refuse RIS dumps generated longer ago than this")
	flag.Parse()
	if handled, err := runASNBuild(flag.CommandLine, *buildASN, *risMinPeers, *risMaxAge); handled {
		if err != nil {
			fmt.Fprintf(os.Stderr, "dispatcher: %v\n", err)
			os.Exit(1)
		}
		return
	}
	recoveryRequested := false
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "recover-unmapped-account", "revoke-account-recovery", "recovery-case", "recovery-output":
			recoveryRequested = true
		}
	})
	if recoveryRequested {
		if err := validateRecoveryFlags(flag.CommandLine, *recoverAccount, *revokeRecovery, *recoveryCase, *recoveryOutput); err != nil {
			fmt.Fprintf(os.Stderr, "dispatcher: %v\n", err)
			os.Exit(1)
		}
	}
	initRequested, initOnly := false, true
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "init-database" {
			initRequested = true
		} else {
			initOnly = false
		}
	})
	if initRequested {
		if !initOnly || flag.NArg() != 0 {
			fmt.Fprintln(os.Stderr, "dispatcher: -init-database cannot be combined with other flags or arguments")
			os.Exit(1)
		}
		if err := storagecheck.BootstrapFresh(context.Background(), storagecheck.Dispatcher, *initDatabase); err != nil {
			fmt.Fprintf(os.Stderr, "dispatcher: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("created dispatcher database %s\n", absoluteDatabasePath(*initDatabase))
		return
	}
	if *version {
		modified := false
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, setting := range info.Settings {
				if setting.Key == "vcs.modified" {
					modified = setting.Value == "true"
				}
			}
		}
		fmt.Printf("{\"module\":%q,\"version\":%q,\"revision\":%q,\"modified\":%t}\n", "github.com/netsec-ethz/debuglet", buildinfo.Version, buildinfo.Revision, modified)
		return
	}

	if *checkDatabase && (*upgrade || *acceptDataLoss || *grant != "" || *revoke != "" || *enroll != "" || *unenroll != "" || *bind != "") {
		fmt.Fprintln(os.Stderr, "dispatcher: -check-database cannot be combined with another administration flag")
		os.Exit(1)
	}
	if (*bind == "") != (*bindCertificate == "") {
		fmt.Fprintln(os.Stderr, "dispatcher: -bind-executor and -bind-certificate must be given together")
		os.Exit(1)
	}
	if *acceptDataLoss && !*upgrade {
		fmt.Fprintln(os.Stderr, "dispatcher: -accept-data-loss is only valid with -upgrade-database")
		os.Exit(1)
	}

	cfg, err := config.LoadConfig(*cfgPath)
	if err != nil {
		panic(fmt.Sprintf("Failed to load dispatcher config: %v", err))
	}
	if recoveryRequested {
		account := *recoverAccount
		if account == "" {
			account = *revokeRecovery
		}
		if err := administerAccountRecovery(context.Background(), cfg, account, *recoveryCase, *recoveryOutput, *revokeRecovery != ""); err != nil {
			fmt.Fprintf(os.Stderr, "dispatcher: %v\n", err)
			os.Exit(1)
		}
		if *revokeRecovery != "" {
			fmt.Printf("unused administrator recovery for account %s revoked\n", account)
		} else {
			fmt.Printf("one-time account recovery code written to %s; expires in 24 hours\n", *recoveryOutput)
		}
		return
	}

	// Checking a database only reads it, so it is safe while the daemon
	// serves it; the answer tells an upgrade whether there is work to do.
	if *checkDatabase {
		err := storagecheck.Check(context.Background(), storagecheck.Dispatcher, cfg.Database.Path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "dispatcher: %v\n", err)
			os.Exit(checkDatabaseStatus(err))
		}
		fmt.Printf("dispatcher database %s is current for this build\n", absoluteDatabasePath(cfg.Database.Path))
		return
	}
	// A database is upgraded only when its operator asks for it, never at
	// start: a normal start refuses an outdated schema instead.
	if *upgrade {
		if *grant != "" || *revoke != "" || *enroll != "" || *unenroll != "" || *bind != "" {
			fmt.Fprintln(os.Stderr, "dispatcher: -upgrade-database cannot be combined with another administration flag")
			os.Exit(1)
		}
		var options []storagecheck.UpgradeOption
		if *acceptDataLoss {
			options = append(options, storagecheck.AcceptDataLoss())
		}
		path := absoluteDatabasePath(cfg.Database.Path)
		fmt.Printf("upgrading dispatcher database %s\n", path)
		version, err := storagecheck.Upgrade(context.Background(), storagecheck.Dispatcher, cfg.Database.Path, options...)
		if err != nil {
			fmt.Fprintf(os.Stderr, "dispatcher: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("database %s now records dispatcher schema version %d\n", path, version)
		// The daemon enforces foreign keys on new writes only; rows an
		// earlier version wrote without them are reported, not changed.
		violations, err := storagecheck.ForeignKeyViolations(context.Background(), cfg.Database.Path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "dispatcher: %v\n", err)
			os.Exit(1)
		}
		for _, violation := range violations {
			fmt.Fprintf(os.Stderr, "dispatcher: warning: %s; the daemon keeps them, but they are not consistent\n", violation)
		}
		return
	}
	// Role administration is deliberately not an HTTP operation: the operator
	// role is granted on the dispatcher host, by whoever already controls the
	// database, and never by anything reachable over the network.
	if *bind != "" && (*grant != "" || *revoke != "" || *enroll != "" || *unenroll != "") {
		fmt.Fprintln(os.Stderr, "dispatcher: -bind-executor cannot be combined with another administration flag")
		os.Exit(1)
	}
	if *grant != "" || *revoke != "" {
		if err := administerRole(context.Background(), cfg, *grant, *revoke); err != nil {
			fmt.Fprintf(os.Stderr, "dispatcher: %v\n", err)
			os.Exit(1)
		}
		return
	}
	// Executor enrollment is administered the same way, and for the same
	// reason: a node credential is bound on the dispatcher host, by whoever
	// already controls the database, never over the network.
	if *enroll != "" || *unenroll != "" {
		if err := administerEnrollment(context.Background(), cfg, *enroll, *unenroll); err != nil {
			fmt.Fprintf(os.Stderr, "dispatcher: %v\n", err)
			os.Exit(1)
		}
		return
	}
	// A certificate the administrator issued is bound the same way: the
	// deployment records the executors whose client certificates it issued.
	if *bind != "" {
		if err := administerBinding(context.Background(), cfg, *bind, *bindCertificate, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "dispatcher: %v\n", err)
			os.Exit(1)
		}
		return
	}

	logger := daemonlog.New(cfg.Logging.LogLevel, cfg.Logging.JSONLogs)
	defer logger.Sync()

	err = daemonlog.Run(logger, "dispatcher", func(ctx context.Context) error {
		return runDispatcher(ctx, cfg, *readyFile, logger)
	})
	if err != nil {
		logger.Error("dispatcher exited with error", zap.Error(err))
		logger.Sync()
		os.Exit(1)
	}
	logger.Info("Dispatcher stopped", zap.String("role", "dispatcher"), zap.Bool("joined", true))
}

// checkDatabaseStatus maps the answer of -check-database to its exit status:
// 3 for a database the upgrade brings to this build keeping its data, 4 for
// one whose upgrade drops the recorded runs, 1 for any other refusal.
func checkDatabaseStatus(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, storagecheck.ErrOutdated) && errors.Is(err, storagecheck.ErrDataLoss):
		return 4
	case errors.Is(err, storagecheck.ErrOutdated):
		return 3
	default:
		return 1
	}
}

// absoluteDatabasePath names the database file an administration mode acts
// on, which is not always next to the configuration file that names it.
func absoluteDatabasePath(path string) string {
	if path == "" {
		return path
	}
	if absolute, err := filepath.Abs(path); err == nil {
		return absolute
	}
	return path
}

func runDispatcher(ctx context.Context, cfg *config.DispatcherConfig, readyFile string, logger *zap.Logger) error {
	// Refuse unusable TLS material and an unsupported schema before opening the
	// database for service, restoring the scheduler or binding a listener.
	for _, file := range cfg.TLSFiles() {
		if err := configcheck.File(file.Field, file.Path); err != nil {
			return err
		}
	}
	security, err := config.LoadServerTLS(cfg.TLS)
	if err != nil {
		return err
	}
	var issuer *enrollment.Signer
	if cfg.ExecutorOnboarding.Enabled {
		issuer, err = enrollment.NewSigner(cfg.ExecutorOnboarding.CACert, cfg.ExecutorOnboarding.CAKey, cfg.TLS.CAFile)
		if err != nil {
			return fmt.Errorf("configure executor onboarding: %w", err)
		}
	}
	db, err := storagecheck.OpenForService(ctx, storagecheck.Dispatcher, cfg.Database.Path)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()
	metadataDB, err := ipmetadata.Open(cfg.Metadata.ASNDatabase, cfg.Metadata.CityDatabase)
	if err != nil {
		return err
	}
	defer metadataDB.Close()
	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	go metadataDB.Watch(watchCtx, metadataReloadInterval, func(r ipmetadata.Reloaded) { logMetadataReload(logger, r) })
	paymentHandler, err := payments.NewPaymentHandler(db, cfg, logger)
	if err != nil {
		return fmt.Errorf("configure payments: %w", err)
	}
	d, err := dispatcher.New(logger, db, cfg.Server.Version, time.Duration(cfg.Scheduler.ExecutorTimeout)*time.Second, time.Duration(cfg.Scheduler.SchedulerGranularityMs)*time.Millisecond, paymentHandler)
	if err != nil {
		return fmt.Errorf("create dispatcher: %w", err)
	}
	defer d.Close()
	if err := d.ConfigureOutputLimits(cfg.Output); err != nil {
		return fmt.Errorf("configure output limits: %w", err)
	}
	if err := d.ConfigureDataLimits(cfg.Admission, cfg.Retention); err != nil {
		return fmt.Errorf("configure account and retention limits: %w", err)
	}
	if err := d.ConfigureEgress(context.Background(), cfg.Egress); err != nil {
		return err
	}
	if err := d.ConfigureAttribution(cfg.Attribution); err != nil {
		return fmt.Errorf("configure attribution history: %w", err)
	}
	if err := d.ConfigureExecutorDisplay(cfg.Executors); err != nil {
		return fmt.Errorf("configure executor display metadata: %w", err)
	}
	if err := d.ConfigureIPMetadata(metadataDB); err != nil {
		return err
	}
	// An executor ID is bound to a node credential only where the listeners
	// actually verify one; with no client certificate there is nothing to bind.
	if security != nil && security.RequireClientIdentity {
		d.Bidi.EnforceEnrollment(enrollment.NewStore(db))
	} else {
		logger.Warn("Executor identities are unverified: without tls.require_client_cert the dispatcher has no node credential to enrol, " +
			"so any peer that reaches the control port registers under the executor ID it claims and displaces the current holder")
	}
	if err := d.RestoreScheduler(ctx); err != nil {
		return fmt.Errorf("restore scheduler: %w", err)
	}

	httpL, grpcL, err := bindDispatcherListeners(ctx, cfg.Server, (&net.ListenConfig{}).Listen)
	if err != nil {
		return err
	}
	if security != nil {
		grpcL = tls.NewListener(grpcL, security.Direct)
	}
	defer httpL.Close()
	defer grpcL.Close()
	reportTransportSecurity(logger, security, httpL.Addr().String(), grpcL.Addr().String())
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	connection := localConnectionMetadata(cfg, httpL.Addr().String(), grpcL.Addr().String())
	if cfg.Server.LocalDevelopment && connection == nil {
		return errors.New("server.local_development is set but this is not a local environment: " +
			"it requires blockchain payments disabled, the TLS listener disabled and both listeners bound to loopback")
	}
	if localDevelopmentProfile(cfg, connection) {
		logger.Warn("HTTP API is serving the local development profile: requests without a credential are served as this dispatcher's local operator",
			zap.String("profile", "local-development"), zap.String("http_address", httpL.Addr().String()))
	}
	g, subCtx := errgroup.WithContext(ctx)
	g.Go(func() error { return d.Bidi.ServeGRPCListener(subCtx, grpcL) })
	g.Go(func() error {
		return serveCombinedWithMetadata(subCtx, httpL, d, cfg, security, db, logger, connection, issuer)
	})
	// A disabled or unconfigured blockchain endpoint runs no payment listener.
	if cfg.Sui.GRPCEndpoint != "" && !cfg.Sui.Disabled {
		g.Go(func() error { return paymentHandler.Start(subCtx) })
	}
	if readyFile != "" {
		err = readiness.Write(readyFile, readiness.Record{
			SchemaVersion: 1, PID: os.Getpid(), HTTPAddr: httpL.Addr().String(), GRPCAddr: grpcL.Addr().String(),
		})
		if err != nil {
			cancel()
			g.Wait()
			return err
		}
		defer os.Remove(readyFile)
	}
	return g.Wait()
}

func bindDispatcherListeners(ctx context.Context, cfg config.ServerConfig, listen func(context.Context, string, string) (net.Listener, error)) (net.Listener, net.Listener, error) {
	httpL, err := listen(ctx, "tcp", net.JoinHostPort(cfg.BindHost, strconv.Itoa(cfg.HTTPPort)))
	if err != nil {
		return nil, nil, fmt.Errorf("HTTP/yamux listen: %w", err)
	}
	grpcL, err := listen(ctx, "tcp", net.JoinHostPort(cfg.BindHost, strconv.Itoa(cfg.GRPCPort)))
	if err != nil {
		httpL.Close()
		return nil, nil, fmt.Errorf("gRPC listen: %w", err)
	}
	return httpL, grpcL, nil
}

func serveCombined(ctx context.Context, lis net.Listener, d *dispatcher.Dispatcher, cfg *config.DispatcherConfig, security *config.ServerTLS, db *sql.DB, logger *zap.Logger) error {
	return serveCombinedWithMetadata(ctx, lis, d, cfg, security, db, logger, nil, nil)
}

func serveCombinedWithMetadata(parent context.Context, lis net.Listener, d *dispatcher.Dispatcher, cfg *config.DispatcherConfig, security *config.ServerTLS, db *sql.DB, logger *zap.Logger, connection *connectionMetadata, issuer *enrollment.Signer) error {
	stopCtx, stop := context.WithCancelCause(parent)
	defer stop(nil)
	g, ctx := errgroup.WithContext(stopCtx)
	// cmux.Close does not interrupt a connection still sniffing its protocol.
	// Keep ownership until HTTP/yamux closes it or this listener shuts down.
	owned := &connectionListener{Listener: lis, conns: make(map[*ownedConn]struct{})}
	var muxed net.Listener = owned
	if security != nil {
		// Terminate before the multiplexer, so the HTTP API and the reverse
		// control stream are the same verified connection the direct gRPC
		// listener requires, and so the matcher reads cleartext framing.
		muxed = tls.NewListener(owned, security.Combined)
	}
	m := cmux.New(muxed)
	httpL := m.Match(cmux.HTTP2(), cmux.HTTP1Fast(http.MethodPatch))
	var yamuxL net.Listener = &memberListener{Listener: m.Match(cmux.Any()), stop: stop}
	if security != nil && security.RequireClientIdentity {
		yamuxL = rpc.VerifiedClientListener(yamuxL, logger)
	}
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		<-ctx.Done()
		m.Close()
		owned.Close()
	}()
	// Service ends by closing the multiplexer and the listener, and an accept
	// loop can see that closure before its own context reports the cancellation
	// behind it. Only the caller's context tells a requested stop from a
	// failure: it reports the stop first, and the group's is cancelled by either.
	// The control server's closure under a live context is told apart by its cause, below.
	failure := func(err error) error {
		if parent.Err() != nil && (errors.Is(err, cmux.ErrServerClosed) || errors.Is(err, cmux.ErrListenerClosed) || errors.Is(err, net.ErrClosed)) {
			return nil
		}
		return err
	}
	g.Go(func() error { return failure(m.Serve()) })
	g.Go(func() error { return failure(startHTTPServer(ctx, httpL, d, cfg, db, logger, connection, issuer)) })
	g.Go(func() error { return failure(d.Bidi.ServeYamux(ctx, yamuxL)) })
	err := g.Wait()
	<-joined // Wait cancels the errgroup context, including successful exits.
	// The group's context keeps the first cause: a member's own failure, or the
	// control server's closure passed down from stopCtx before the multiplexer
	// was closed. A nil err is a stop the caller requested, whatever the cause.
	if err != nil && errors.Is(context.Cause(ctx), errControlServerClosed) {
		return errControlServerClosed
	}
	return err
}

// errControlServerClosed is returned when the control server is closed while
// the caller's context is live.
var errControlServerClosed = errors.New("control server closed while the combined listener was serving")

// memberListener is the control server's share of the multiplexer. Closing it
// leaves the shared listener open and ends the combined listener deliberately,
// with the control server's closure as the cause, unless an accept has already
// failed: the member is then ending with the multiplexer and asks for nothing.
type memberListener struct {
	net.Listener
	stop  context.CancelCauseFunc
	ended atomic.Bool
}

func (l *memberListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		l.ended.Store(true)
	}
	return conn, err
}

func (l *memberListener) Close() error {
	if !l.ended.Load() {
		l.stop(errControlServerClosed)
	}
	return nil
}

type connectionListener struct {
	net.Listener
	mu     sync.Mutex
	closed bool
	conns  map[*ownedConn]struct{}
}

func (l *connectionListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		conn.Close()
		return nil, net.ErrClosed
	}
	owned := &ownedConn{Conn: conn, owner: l}
	l.conns[owned] = struct{}{}
	return owned, nil
}

func (l *connectionListener) Close() error {
	l.mu.Lock()
	l.closed = true
	conns := make([]*ownedConn, 0, len(l.conns))
	for conn := range l.conns {
		conns = append(conns, conn)
	}
	l.mu.Unlock()
	err := l.Listener.Close()
	for _, conn := range conns {
		conn.Close()
	}
	return err
}

type ownedConn struct {
	net.Conn
	owner *connectionListener
	once  sync.Once
	err   error
}

func (c *ownedConn) Close() error {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		c.owner.mu.Lock()
		delete(c.owner.conns, c)
		c.owner.mu.Unlock()
	})
	return c.err
}

// startHTTPServer runs the Echo-based HTTP API on the given listener.
func startHTTPServer(ctx context.Context, lis net.Listener, manager *dispatcher.Dispatcher, cfg *config.DispatcherConfig, db *sql.DB, logger *zap.Logger, connection *connectionMetadata, issuer *enrollment.Signer) error {
	if cfg.GitHubOAuth.Enabled && (os.Getenv("GITHUB_OAUTH_CLIENT_ID") == "" || os.Getenv("GITHUB_OAUTH_CLIENT_SECRET") == "") {
		return errors.New("github_oauth.enabled requires GITHUB_OAUTH_CLIENT_ID and GITHUB_OAUTH_CLIENT_SECRET")
	}
	if cfg.CILogonOIDC.Enabled && (os.Getenv("CILOGON_CLIENT_ID") == "" || os.Getenv("CILOGON_CLIENT_SECRET") == "") {
		return errors.New("cilogon_oidc.enabled requires CILOGON_CLIENT_ID and CILOGON_CLIENT_SECRET")
	}
	assistant, err := configuredAssistant(cfg.Studio.Assistant)
	if err != nil {
		return err
	}
	personalAssistant, err := configuredPersonalAssistant(cfg.Studio.Assistant, db)
	if err != nil {
		return err
	}
	// The local development profile of the HTTP API needs both the operator's
	// explicit opt-in and an environment this command recognises as local:
	// blockchain payments disabled, the TLS listener disabled and both listeners
	// on loopback. Any other configuration, including every generated deployment
	// example, runs the API with authentication and authorization enforced. The
	// cookie's Secure attribute comes from this daemon's own transport, never
	// from a request header, for the reason recorded at the Serve call below.
	trustedProxies, proxyErr := cfg.Attribution.TrustedProxyPrefixes()
	if proxyErr != nil {
		return proxyErr
	}
	handler := api.NewHandler(manager, db, logger,
		api.Studio(cfg.Studio),
		api.Assistant(assistant),
		personalAssistant,
		api.ExecutorOnboarding(cfg.ExecutorOnboarding, issuer),
		api.AttributionTrustedProxies(trustedProxies),
		api.MetricsStateDirectory(filepath.Dir(cfg.Database.Path)),
		api.LocalDevelopment(localDevelopmentProfile(cfg, connection)),
		api.CookieSecure(!cfg.TLS.Disable || cfg.Server.BehindTLSTerminator),
		api.Authentication(cfg.Authentication.PublicURL, cfg.Authentication.DeviceVerificationURL),
		api.FederatedLoginOnly(cfg.Authentication.FederatedLoginOnly),
		api.CILogon(api.CILogonConfig{AllowedIDPs: cfg.CILogonOIDC.AllowedIDPs, Enabled: cfg.CILogonOIDC.Enabled, Issuer: cfg.CILogonOIDC.Issuer, ClientID: os.Getenv("CILOGON_CLIENT_ID"), ClientSecret: os.Getenv("CILOGON_CLIENT_SECRET"), CallbackURL: cfg.CILogonOIDC.CallbackURL, SuccessURL: cfg.CILogonOIDC.SuccessURL}),
		api.GitHubOAuth(api.GitHubOAuthConfig{
			AllowedUserIDs: cfg.GitHubOAuth.AllowedUserIDs,
			Enabled:        cfg.GitHubOAuth.Enabled, ClientID: os.Getenv("GITHUB_OAUTH_CLIENT_ID"),
			ClientSecret: os.Getenv("GITHUB_OAUTH_CLIENT_SECRET"),
			CallbackURL:  cfg.GitHubOAuth.CallbackURL, SuccessURL: cfg.GitHubOAuth.SuccessURL,
		}))

	e := echo.New()
	e.HideBanner = true
	e.HidePort = true
	e.Use(api.RequestLog(logger))
	e.Use(middleware.Recover())
	corsConfig := middleware.DefaultCORSConfig
	corsConfig.ExposeHeaders = []string{api.VersionHeader}
	if len(cfg.CORS.AllowedOrigins) > 0 {
		corsConfig.AllowOrigins = cfg.CORS.AllowedOrigins
		corsConfig.AllowCredentials = true
	}
	e.Use(middleware.CORSWithConfig(corsConfig))

	handler.RegisterRoutes(e)
	if connection != nil {
		e.GET("/connection", func(c echo.Context) error { return c.JSON(http.StatusOK, connection) })
	}

	logger.Info("Dispatcher HTTP API started", zap.String("address", lis.Addr().String()))

	// The combined listener terminates TLS before the protocol multiplexer, so
	// this server always reads the cleartext the multiplexer routed to it: the
	// request carries no TLS state and reports the http scheme even for a
	// connection that was terminated. Anything depending on the real scheme — a
	// session cookie's Secure attribute, an absolute URL, a scheme-dependent
	// redirect — must be told by the listener that accepted the connection,
	// which is the only place that knows.
	server := &http.Server{Handler: e}
	done, joined := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(joined)
		select {
		case <-ctx.Done():
			server.Close()
		case <-done:
		}
	}()
	defer func() { server.Close(); close(done); <-joined }()
	err = server.Serve(lis)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// administerRole sets the role of one existing account in the configured
// database and returns. It applies the same schema checks the daemon applies
// before serving, so it never writes to a database this build does not
// support, and it reports an identifier that names no account rather than
// creating one.
func administerRole(ctx context.Context, cfg *config.DispatcherConfig, grant, revoke string) error {
	if grant != "" && revoke != "" {
		return errors.New("-grant-operator and -revoke-operator cannot be combined")
	}
	id, role := grant, api.RoleOperator
	if grant == "" {
		id, role = revoke, api.RoleUser
	}
	account, err := uuid.Parse(id)
	if err != nil {
		return fmt.Errorf("account identifier is not a UUID: %w", err)
	}
	if err := storagecheck.Check(ctx, storagecheck.Dispatcher, cfg.Database.Path); err != nil {
		return err
	}
	db, err := sqlitedb.Open(cfg.Database.Path)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()
	changed, err := database.New(db).SetUserRole(ctx, database.SetUserRoleParams{Role: role, Uuid: account})
	if err != nil {
		return fmt.Errorf("set account role: %w", err)
	}
	if changed == 0 {
		return fmt.Errorf("no account %s exists in %s", account, cfg.Database.Path)
	}
	fmt.Printf("account %s now has role %s\n", account, role)
	return nil
}

// administerEnrollment creates or deletes one executor's node credential in
// the configured database and returns. It applies the same schema checks the
// daemon applies before serving. The printed token is shown once and stored
// only as a digest, so a lost token is replaced rather than recovered.
func administerEnrollment(ctx context.Context, cfg *config.DispatcherConfig, enroll, revoke string) error {
	if enroll != "" && revoke != "" {
		return errors.New("-enroll-executor and -revoke-executor cannot be combined")
	}
	if err := storagecheck.Check(ctx, storagecheck.Dispatcher, cfg.Database.Path); err != nil {
		return err
	}
	db, err := sqlitedb.Open(cfg.Database.Path)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()
	store := enrollment.NewStore(db)
	if revoke != "" {
		removed, err := store.Revoke(ctx, revoke)
		if err != nil {
			return err
		}
		if !removed.Binding && removed.Tokens == 0 {
			return fmt.Errorf("executor %q has no enrolled certificate and no unused token in %s", revoke, cfg.Database.Path)
		}
		if removed.Binding {
			fmt.Printf("executor %s is no longer enrolled; its certificate is refused from now on\n", revoke)
		}
		if removed.Tokens != 0 {
			fmt.Printf("dropped %d unused enrollment token(s) of executor %s\n", removed.Tokens, revoke)
		}
		return nil
	}
	token, err := store.Issue(ctx, enroll, enrollment.DefaultLifetime)
	if err != nil {
		return err
	}
	if !cfg.TLS.RequireClientCert {
		fmt.Fprintln(os.Stderr, "dispatcher: tls.require_client_cert is not set, so this dispatcher does not verify executor identities and will ignore this token")
	}
	// A token the operator never received must not stay usable, so a failed
	// print — a closed pipe, a full disk — takes the row with it.
	if _, err := fmt.Printf("enrollment token for executor %s, usable once and valid for %s:\n%s\n", enroll, enrollment.DefaultLifetime, token); err != nil {
		if _, dropErr := store.DropTokens(ctx, enroll); dropErr != nil {
			return errors.Join(err, dropErr)
		}
		return fmt.Errorf("print enrollment token: %w", err)
	}
	return nil
}

// administerBinding binds executorID to the client certificate in certPath,
// which the administrator issued from the authority in tls.ca_file, and
// returns. It is how executors deployed with administrator-issued
// certificates are admitted once tls.require_client_cert is on: no token is
// involved, because whoever controls this database already vouches for them.
// The certificate is verified as the transport would verify it, so a binding
// that could never admit its executor is refused rather than recorded.
// Binding the certificate already bound changes nothing; a different one
// replaces that executor ID's binding and no other.
func administerBinding(ctx context.Context, cfg *config.DispatcherConfig, executorID, certPath string, out io.Writer) error {
	if cfg.TLS.CAFile == "" {
		return errors.New("tls.ca_file is not set, so there is no authority to verify the certificate against; configure the authority executor certificates are checked with first")
	}
	now := time.Now()
	roots, err := tlsfiles.TrustRoots("tls.ca_file", cfg.TLS.CAFile, now)
	if err != nil {
		return err
	}
	certPEM, err := readBounded(certPath, enrollment.MaxCertificateBytes)
	if err != nil {
		return fmt.Errorf("-bind-certificate: %w", err)
	}
	fingerprint, err := enrollment.CertificateFingerprint(executorID, certPEM, roots, now)
	if err != nil {
		return fmt.Errorf("-bind-certificate %s: %w", certPath, err)
	}
	if err := storagecheck.Check(ctx, storagecheck.Dispatcher, cfg.Database.Path); err != nil {
		return err
	}
	db, err := sqlitedb.Open(cfg.Database.Path)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()
	binding, err := enrollment.NewStore(db).Bind(ctx, executorID, fingerprint)
	if err != nil {
		return err
	}
	if !cfg.TLS.RequireClientCert {
		fmt.Fprintln(os.Stderr, "dispatcher: tls.require_client_cert is not set, so this dispatcher does not check this binding until it is")
	}
	switch {
	case !binding.Changed:
		_, err = fmt.Fprintf(out, "executor %s is already bound to certificate sha256:%s\n", executorID, fingerprint)
	case binding.Previous == "":
		_, err = fmt.Fprintf(out, "executor %s is now bound to certificate sha256:%s\n", executorID, fingerprint)
	default:
		_, err = fmt.Fprintf(out, "executor %s is now bound to certificate sha256:%s, replacing sha256:%s\n", executorID, fingerprint, binding.Previous)
	}
	return err
}

// readBounded reads a file of at most limit bytes.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return data, nil
}

// localDevelopmentProfile reports whether the HTTP API serves its local
// development profile. It takes both the operator's explicit opt-in and an
// environment this daemon recognises as local: neither alone turns
// authentication off, so a deployment that happens to bind loopback behind a
// proxy keeps enforcing it.
func localDevelopmentProfile(cfg *config.DispatcherConfig, connection *connectionMetadata) bool {
	return cfg != nil && cfg.Server.LocalDevelopment && connection != nil
}

// reportTransportSecurity records the profile the listeners actually serve.
// Plaintext stays available for the trusted local profile, where both listeners
// are on this machine's loopback interface, and for a deployment that
// terminates TLS in front of the dispatcher on a network only the terminator
// can reach. Anywhere else it is an exposed control plane, which is said here
// rather than left to be discovered from a packet capture.
func reportTransportSecurity(logger *zap.Logger, security *config.ServerTLS, httpAddress, grpcAddress string) {
	if security != nil {
		logger.Info("Dispatcher listeners terminate TLS",
			zap.Bool("client_certificate_required", security.RequireClientIdentity))
		return
	}
	exposed := make([]string, 0, 2)
	for _, address := range []string{httpAddress, grpcAddress} {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			continue
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			exposed = append(exposed, address)
		}
	}
	if len(exposed) == 0 {
		logger.Info("Dispatcher listeners serve plaintext on loopback")
		return
	}
	logger.Warn("Dispatcher listeners serve plaintext off loopback: every HTTP request and every control session token on these addresses is readable on the path. Set tls.disable = false with tls.cert_file and tls.key_file, or keep a TLS terminator in front on a network only it can reach",
		zap.Strings("addresses", exposed))
}

// connectionMetadata describes the addresses the listeners actually bound, never
// configured or inferred port numbers. It is served only with payments and TLS
// disabled and both listeners on loopback; it does not require the local
// development opt-in.
type connectionMetadata struct {
	SchemaVersion int    `json:"schema_version"`
	Mode          string `json:"mode"`
	GRPCAddress   string `json:"grpc_address"`
	YamuxAddress  string `json:"yamux_address"`
}

func localConnectionMetadata(cfg *config.DispatcherConfig, httpAddress, grpcAddress string) *connectionMetadata {
	if !cfg.Sui.Disabled || !cfg.TLS.Disable {
		return nil
	}
	for _, address := range []string{httpAddress, grpcAddress} {
		host, port, err := net.SplitHostPort(address)
		ip := net.ParseIP(host)
		number, portErr := strconv.Atoi(port)
		if err != nil || ip == nil || !ip.IsLoopback() || portErr != nil || number < 1 || number > 65535 {
			return nil
		}
	}
	return &connectionMetadata{SchemaVersion: 1, Mode: "local-test", GRPCAddress: grpcAddress, YamuxAddress: httpAddress}
}
