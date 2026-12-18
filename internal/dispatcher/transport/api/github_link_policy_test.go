// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ETH Zurich

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v4"
	"go.uber.org/zap"
)

func TestExistingGitHubLinkOutsideAllowlistIsNotAUsableAlternative(t *testing.T) {
	f := identityFixture(t)
	browser := credentialBrowser(t, f)
	confirm := []byte(`{"confirm":true}`)
	for _, id := range []struct{ provider, issuer, subject string }{
		{"github", "https://github.com", "42"},
		{"cilogon", "https://cilogon.org", "researcher"},
	} {
		seedPendingIdentity(t, f, browser, id.provider, id.issuer, id.subject)
		status, _, body, response := authRequest(t, f, http.MethodPost, "/me/identities/"+id.provider+"/confirm", confirm, browser)
		if status != http.StatusNoContent {
			t.Fatalf("link %s before policy change: %d %s", id.provider, status, body)
		}
		browser = changedBrowser(t, response)
	}

	// Keep the existing session and database across the admission policy change.
	e := echo.New()
	NewHandler(f.d, f.db, zap.NewNop(), FederatedLoginOnly(true),
		GitHubOAuth(GitHubOAuthConfig{Enabled: true, ClientID: "client", ClientSecret: "secret", AllowedUserIDs: []int64{99}}),
		CILogon(CILogonConfig{Enabled: true, ClientID: "client", ClientSecret: "secret", Issuer: "https://cilogon.org"})).RegisterRoutes(e)
	restricted := *f
	restricted.root = httptest.NewServer(e)
	t.Cleanup(restricted.root.Close)

	status, _, body, _ := authRequest(t, &restricted, http.MethodGet, "/me/identities", nil, browser)
	var listed struct {
		Identities []struct {
			Provider string
			Enabled  bool
		}
	}
	if status != http.StatusOK || json.Unmarshal(body, &listed) != nil || len(listed.Identities) != 2 {
		t.Fatalf("list linked identities: %d %s", status, body)
	}
	for _, identity := range listed.Identities {
		if identity.Enabled != (identity.Provider == "cilogon") {
			t.Errorf("unexpected availability of %s: %t", identity.Provider, identity.Enabled)
		}
	}
	status, _ = authStatus(t, &restricted, http.MethodDelete, "/me/identities/cilogon", confirm, browser)
	if status != http.StatusConflict {
		t.Fatalf("removing the last permitted identity = %d, want 409", status)
	}
}
