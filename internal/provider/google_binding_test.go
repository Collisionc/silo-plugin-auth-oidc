package provider

import (
	"strings"
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

// A known issuer mismatch can be decided before contacting the new provider.
func requireNoCheckRequests(t *testing.T, idp *oidctest.IdP) {
	t.Helper()
	var discovery int
	idp.Set(func(idp *oidctest.IdP) { discovery = idp.DiscoveryHits })
	jwks, userinfo := idp.Counts()
	if tokens := tokenCount(idp); discovery != 0 || jwks != 0 || tokens != 0 || userinfo != 0 {
		t.Errorf("unexpected provider calls: discovery=%d JWKS=%d token=%d userinfo=%d", discovery, jwks, tokens, userinfo)
	}
}

func TestGoogleCheckAfterSwitchFromRotatingProvider(t *testing.T) {
	old := newIdP(t)
	old.Set(func(idp *oidctest.IdP) { idp.RotateRefreshTokens = true })
	p := newProvider(t, baseSettings(old))
	account := signIn(t, p, old, "alice").account
	requireAccount(t, account)
	// Simulate Silo losing the answer after the provider spent the token.
	// Returning that state again would tell Silo the token is still current.
	requireRotated(t, account, checkAccount(t, p, account))

	for _, clientID := range []string{old.ClientID, "new-client"} {
		t.Run(clientID, func(t *testing.T) {
			google := googleIdP(t)
			google.Set(func(idp *oidctest.IdP) { idp.ClientID = clientID })
			resp := checkAccount(t, newGoogleProvider(t, google, baseSettings(google)), account)
			requireNoCheckRequests(t, google)
			requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
			if resp.GetAccount().GetRefreshState() != nil {
				t.Error("a check with another issuer settled the lost refresh answer")
			}
		})
	}
}

func TestGoogleCheckAfterIssuerChangeWithUnavailableKeys(t *testing.T) {
	google := googleIdP(t)
	account := signIn(t, newGoogleProvider(t, google, baseSettings(google)), google, "alice").account
	requireAccount(t, account)
	other := newIdP(t)
	other.Set(func(idp *oidctest.IdP) { idp.JWKSStatus = 503 })
	resp := checkAccount(t, newGoogleProvider(t, google, baseSettings(other)), account)
	requireNoCheckRequests(t, other)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	if !proto.Equal(resp.GetAccount().GetRefreshState(), account.GetRefreshState()) {
		t.Error("the Google refresh state was not returned unchanged")
	}
}

func TestGoogleCheckRequiresOriginalClient(t *testing.T) {
	google := googleIdP(t)
	const other = "second-audience"
	google.Set(func(idp *oidctest.IdP) {
		idp.MutateIDToken = func(claims map[string]any) {
			claims["aud"] = []string{idp.ClientID, other}
			claims["azp"] = idp.ClientID
		}
	})
	p := newGoogleProvider(t, google, baseSettings(google))
	account := signIn(t, p, google, "alice").account
	requireAccount(t, account)
	tokens := tokenCount(google)
	cfg := baseSettings(google)
	cfg.connection["client_id"] = other
	resp := checkAccount(t, newGoogleProvider(t, google, cfg), account)
	if tokenCount(google) != tokens {
		t.Error("a second audience redeemed a token issued to the original authorized party")
	}
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	if !proto.Equal(resp.GetAccount().GetRefreshState(), account.GetRefreshState()) {
		t.Error("the original client's refresh state was not preserved")
	}
}

func TestGoogleCheckRequiresReadableStoredIDToken(t *testing.T) {
	google := googleIdP(t)
	p := newGoogleProvider(t, google, baseSettings(google))
	account := signIn(t, p, google, "alice").account
	requireAccount(t, account)
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"missing", func(fields map[string]any) { delete(fields, refreshIDToken) }},
		{"unreadable", func(fields map[string]any) { fields[refreshIDToken] = "malformed" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tokens := tokenCount(google)
			resp := checkAccount(t, p, withStateFields(t, account, tc.edit))
			if tokenCount(google) != tokens {
				t.Error("presented a refresh token without establishing its issuer and client")
			}
			requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
		})
	}
}

func TestGoogleLogoutHintRequiresMatchingIssuerAndClient(t *testing.T) {
	google := googleIdP(t)
	google.Set(func(idp *oidctest.IdP) {
		idp.MutateIDToken = func(claims map[string]any) {
			claims["iss"] = strings.TrimPrefix(idp.Issuer, "https://")
		}
	})
	account := signIn(t, newGoogleProvider(t, google, baseSettings(google)), google, "alice").account
	requireAccount(t, account)
	other := newIdP(t)
	bad := withStateFields(t, account, func(fields map[string]any) { fields[refreshIDToken] = "malformed" })
	for _, tc := range []struct {
		name     string
		issuer   *oidctest.IdP
		client   string
		account  *pluginv1.AuthenticateResponse
		wantHint bool
	}{
		{"matching schemeless issuer", google, google.ClientID, account, true},
		{"issuer changed", other, google.ClientID, account, false},
		{"client changed", google, "new-client", account, false},
		{"unreadable ID token", google, google.ClientID, bad, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseSettings(tc.issuer)
			cfg.connection["provider_logout"] = true
			cfg.connection["client_id"] = tc.client
			p := newGoogleProvider(t, google, cfg)
			resp, err := p.EndSessionUrl(t.Context(), &pluginv1.AuthEndSessionUrlRequest{
				ExternalSubject: tc.account.GetExternalSubject(),
				RefreshState:    tc.account.GetRefreshState(),
			})
			if err != nil {
				t.Fatal(err)
			}
			query := mustQuery(t, resp.GetUrl())
			if tc.wantHint {
				if got := query.Get("id_token_hint"); got == "" || got != tc.account.GetRefreshState().GetFields()[refreshIDToken].GetStringValue() {
					t.Error("the matching client's logout hint was not preserved")
				}
			} else if query.Has("id_token_hint") {
				t.Error("the logout URL included an ID token without a matching issuer and client")
			}
		})
	}
}
