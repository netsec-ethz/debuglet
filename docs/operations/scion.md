# SCION experiments

The visual builder can discover SCION paths, select a path by its stable ID,
exchange a UDP payload, and receive or reply on a SCION listener. Path discovery
runs on the selected executor. These blocks do not make TCP, HTTP or TLS use
SCION; coordinated experiments still use their existing TCP control channel.

## Prepare a dedicated executor

Use an executor reserved for trusted experiment authors. SCION is not supported
by the shared isolation profile or by dispatcher aggregate egress grants. Do not
disable those protections on a public executor to make a SCION experiment run.
Use a dedicated deployment whose operators have accepted this profile instead.

For a new packaged service, follow [persistent executor onboarding](executor-onboarding.md#run-persistently-on-linux)
through `dbl executor join`. Before installing and starting the unit, edit
`/var/lib/debuglet/executors/NAME/service.toml`. For an existing dedicated
service, first [drain it](services.md#restart-or-renew-an-enrolled-executor)
and confirm joined shutdown. Enrollment sets `disable_scion_environment = true`,
`scion = false` and `inbound = false`.

On a host with its SCION endhost stack configured, use the following settings.
Edit keys in the existing TOML tables and add any missing table once.

```toml
[isolation]
profile = "trusted"

[network]
disable_scion_environment = false

[network.policy]
scion = true
inbound = true # For participants that accept incoming connections or datagrams.
```

The packaged service can read the host's `/etc/scion/environment.json`.
Check that `general.default_isd_as` selects the local AS and its entry in
`ases` has the correct `daemon_address`. Without a configured address, the
loader defaults to `127.0.0.1:30255`. The capability probe requires a literal
IP and nonzero port reachable from the executor's own network namespace.
Container loopback reaches only services in that namespace. Keep the generated
systemd unit intact. Managed reinstall, resume and package replacement refuse
edited units and systemd drop-ins.

For foreground or container launchers that supply their own environment, the
TOML setting determines which variable to pass to the executor process.

| `network.disable_scion_environment` | How startup selects the daemon |
| --- | --- |
| `false` or omitted | `SCION_DAEMON` takes precedence over the host SCION file, followed by the library default. Startup writes the selected value to `SCION_DAEMON_ADDRESS`, replacing any inherited value there. |
| `true` | Startup skips the loader. Set `SCION_DAEMON_ADDRESS` directly so the executor can probe the daemon. |

The coordinated path comparison uses ordinary TCP listeners on both
participants. Configure each executor's `network.public_host` and
`network.public_ports` with an address and TCP port range reachable from the
other participant, and allow inbound TCP through each host's policy and
firewall. SCION path discovery alone needs no incoming listener.

The dedicated dispatcher's `[egress] enabled` setting must be `false` (its
default). A dispatcher with aggregate grants enabled refuses SCION listeners;
the executor refuses SCION on any run carrying an aggregate grant. Existing
grants must retire before changing that dispatcher setting; see
[aggregate egress](aggregate-egress.md).

Trusted isolation does not provide the shared profile's hard process CPU/memory
boundary. SCION traffic is not TESLA-tagged, and an `ebpf` enforcement label does
not establish SCION packet coverage. Normal destination restrictions and
application-payload accounting still apply. See [guest isolation](guest-isolation.md)
and [socket limits](socket-limits.md) before choosing this deployment profile.

## Check local readiness

Finish the service-install step in the onboarding guide, or resume the
existing drained service. From a CLI configured for the same dispatcher, run
`dbl --output json nodes --protocol scion`. Find each expected executor ID
and check its reported `scion_isd_as.value`. The SCION protocol appears when
the daemon reports a local ISD-AS and the executor can select a local address
toward a control-service endpoint. An executor can report its ISD-AS even
if it cannot find that local route. Inspect `listeners.value` for `scion` on a
SCION receiver and for `tcp` on both coordinated participants.

If an executor is missing, `dbl --output json nodes` shows the unfiltered
report. Check control readiness, capability freshness, the saved network
policy, and the daemon endpoint in service context. Public reports redact
`connectivity.scion_host`. The optional `connectivity.scion_path_target`
queries the daemon for a path to one remote ISD-AS. An unset target leaves
that check untested. See [executor discovery](executor-discovery.md#controlled-connectivity-observations).

## Build and check a measurement

1. Select updated executors that report SCION support and the required host
   functions. A positive report means the local daemon and local address were
   available; it does not prove reachability to another AS.
2. For a paired experiment, have the receiver publish its SCION listener address
   over the experiment's TCP channel. The builder adds the selected peers' SCION
   host IPs to the run destination policy. Keep TCP listener connectivity working
   on both participants for coordination.
3. Use the [SCION path comparison](../../examples/workflows/experiments/scion-path-comparison.json)
   to discover paths to that address, choose an ID from the returned paths, then
   perform an exchange using that exact ID. Give the receiver a bounded receive
   operation followed by a reply. Discovery alone sends no measurement payload
   to the peer and is not an echo test.
4. Report path ID, hop/interface metadata, response and elapsed time. An empty
   path list, expiry, timeout or unavailable selected path is a measurement
   outcome; do not turn it into zero latency or silently choose another path.

Addresses use `ISD-AS,IP:port`, for example `1-ff00:0:110,192.0.2.4:4000` or
`1-ff00:0:110,[2001:db8::4]:4000`. These are documentation addresses; replace them
with the receiver's actual address. The destination policy is host-IP scoped,
not ISD-AS scoped, and the operator's port and reserved-address rules still
apply. The sender and receiver must each permit the other's SCION host IP.

For the first deployment check, the comparison table must contain a row with
`ok = true`, `echo_matches = true` and the same nonempty `requested_path` and
`actual_path`. That row records a round trip and identifies its outgoing path.
Retain the two executor IDs, the run result and the path metadata. Compare
another discovered path if one exists.
