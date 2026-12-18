package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v4"
	"go.uber.org/zap"
)

func TestFederatedLoginOnly(t *testing.T) {
	original := credentialFixture(t)
	account, _, _ := authAccount(t, original, "existing researcher")
	browser := credentialBrowser(t, original)
	key := createTestCredential(t, original, browser, "account:read")

	// Simulate restarting the dispatcher with the same account database.
	e := echo.New()
	NewHandler(original.d, original.db, zap.NewNop(), FederatedLoginOnly(true),
		Authentication(credentialTestAudience, "https://dispatcher.example/console/device")).RegisterRoutes(e)
	restricted := *original
	restricted.root = httptest.NewServer(e)
	t.Cleanup(restricted.root.Close)

	for _, req := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPut, "/user", CreateUserRequest{Name: "new researcher"}},
		{http.MethodPost, "/auth/login", LoginRequest{AccountKey: account.AccountKey}},
		{http.MethodPost, "/auth/recover", RecoverRequest{RecoveryCode: account.RecoveryCode}},
	} {
		status, _ := authStatus(t, &restricted, req.method, req.path, credentialJSON(t, req.body), nil)
		if status != http.StatusNotFound {
			t.Errorf("%s %s = %d; want 404", req.method, req.path, status)
		}
	}
	status, _, body, _ := authRequest(t, &restricted, http.MethodGet, "/auth/providers", nil, nil)
	var options struct {
		FederatedOnly bool `json:"federated_login_only"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &options) != nil || !options.FederatedOnly {
		t.Fatalf("provider discovery did not advertise federated-only login: %d %s", status, body)
	}
	if status, _ := authAs(t, &restricted, key.Token, http.MethodGet, "/me", nil); status != http.StatusOK {
		t.Fatalf("existing API credential: %d", status)
	}
	device := startTestDevice(t, &restricted)
	approval := DeviceApprovalRequest{UserCode: device.UserCode, Audience: device.Audience, Confirm: true}
	if status, _ := authStatus(t, &restricted, http.MethodPost, "/auth/device/approve", credentialJSON(t, approval), browser); status != http.StatusNoContent {
		t.Fatalf("existing browser session approving device: %d", status)
	}
	readyDevicePoll(t, &restricted)
	if poll := pollTestDevice(t, &restricted, device); poll.State != "authorized" || poll.Credential == nil {
		t.Fatalf("device login after approval: %s", poll.State)
	}
}
