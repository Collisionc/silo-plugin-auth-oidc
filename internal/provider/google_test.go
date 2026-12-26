package provider

import (
	"cmp"
	"context"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidc"
	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

// googleIdP starts a test provider in Google's mode.
func googleIdP(t *testing.T) *oidctest.IdP {
	t.Helper()
	idp := newIdP(t)
	idp.Set(func(idp *oidctest.IdP) { idp.Google = true })
	return idp
}

// newGoogleProvider is newProvider treating idp's issuer as Google's.
func newGoogleProvider(t *testing.T, idp *oidctest.IdP, cfg settings) *Provider {
	t.Helper()
	p := googleProvider(idp)
	if err := p.Configure(context.Background(), cfg.entries(t)); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	return p
}

// googleProvider is an unconfigured provider treating idp's issuer as
// Google's.
func googleProvider(idp *oidctest.IdP) *Provider {
	p := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	p.googleIssuer = idp.Issuer
	return p
}

// signInWith is signIn with the host's InitAuthorize fields (linking,
// prompt) set by req.
func signInWith(t *testing.T, p *Provider, idp *oidctest.IdP, login string, req *pluginv1.InitAuthorizeRequest) signInResult {
	t.Helper()
	req.RedirectUri, req.State = testRedirect, "host-state-"+login
	init, err := p.InitAuthorize(context.Background(), req)
	if err != nil {
		t.Fatalf("InitAuthorize: %v", err)
	}
	code, state, err := idp.Login(init.GetAuthorizeUrl(), login)
	if err != nil {
		t.Fatalf("login at IdP: %v", err)
	}
	account, err := p.ExchangeCode(context.Background(), &pluginv1.ExchangeCodeRequest{
		Code: code, State: state, RedirectUri: testRedirect, ProviderState: init.GetProviderState(),
	})
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	return signInResult{init: init, account: account}
}

func storedRefreshToken(account *pluginv1.AuthenticateResponse) string {
	return account.GetRefreshState().GetFields()[refreshToken].GetStringValue()
}

func TestGoogleMethodOnlyForGooglesExactIssuer(t *testing.T) {
	tests := []struct {
		name       string
		issuer     string
		offline    bool
		wantGoogle bool
	}{
		{"Google with offline access", "https://accounts.google.com", true, true},
		{"Google without offline access", "https://accounts.google.com", false, false},
		{"Google's issuer with a trailing slash", "https://accounts.google.com/", true, false},
		{"another issuer", "https://kc.example/realms/silo", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := ParseConfig(settings{connection: map[string]any{
				"issuer_url": tt.issuer, "request_offline_access": tt.offline,
				// A scope typed into Scopes is dropped too with Google's method.
				"scopes": "openid email offline_access",
			}}.entries(t))
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.googleOffline(); got != tt.wantGoogle {
				t.Errorf("googleOffline = %v, want %v", got, tt.wantGoogle)
			}
			if got := slices.Contains(cfg.RequestedScopes(), "offline_access"); got == tt.wantGoogle {
				t.Errorf("RequestedScopes = %v; offline_access must be sent exactly when Google's method is not used", cfg.RequestedScopes())
			}
		})
	}
}

func TestKeepRefreshTokenByMethod(t *testing.T) {
	// Google grants no offline_access scope; its answer names the granted
	// email and profile scopes by URL.
	token := &oidc.TokenResponse{RefreshToken: "rt",
		Scope: "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile"}
	google := Config{Issuer: oidc.GoogleIssuer, RequestOfflineAccess: true}
	if !keepRefreshToken(google, token) {
		t.Error("Google's method refused a refresh token Google returned")
	}
	scope := Config{Issuer: "https://kc.example/realms/silo", RequestOfflineAccess: true}
	if keepRefreshToken(scope, token) {
		t.Error("the scope method kept a refresh token without offline_access granted")
	}
	// With Request offline access off nothing is kept, not even a token
	// with offline_access granted (typed into Scopes) or one from Google.
	granted := &oidc.TokenResponse{RefreshToken: "rt", Scope: "openid offline_access"}
	if keepRefreshToken(Config{Issuer: "https://kc.example/realms/silo"}, granted) {
		t.Error("a refresh token with offline_access granted was kept with Request offline access off")
	}
	if keepRefreshToken(Config{Issuer: oidc.GoogleIssuer}, token) {
		t.Error("a Google refresh token was kept with Request offline access off")
	}
}

func TestGoogleSignInKeepsRefreshTokenAndChecks(t *testing.T) {
	idp := googleIdP(t)
	p := newGoogleProvider(t, idp, baseSettings(idp))
	result := signIn(t, p, idp, "alice")
	requireAccount(t, result.account)

	query := mustQuery(t, result.init.GetAuthorizeUrl())
	if query.Get("access_type") != "offline" {
		t.Errorf("access_type = %q, want offline", query.Get("access_type"))
	}
	if slices.Contains(strings.Fields(query.Get("scope")), "offline_access") {
		t.Errorf("scope %q carries offline_access, which Google does not list", query.Get("scope"))
	}
	if query.Has("prompt") || query.Has("claims") {
		t.Error("an ordinary sign-in requested a prompt or additional claims")
	}
	refresh := storedRefreshToken(result.account)
	if refresh == "" {
		t.Fatal("the refresh token Google returned was not kept")
	}

	// The test provider's refresh answer carries an ID token and no refresh
	// token; Google's may carry an ID token.
	resp := checkAccount(t, p, result.account)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	if got := storedRefreshToken(resp.GetAccount()); got != refresh {
		t.Error("the refresh token changed after a refresh that returned none")
	}
	if resp.GetAccount().GetExternalSubject() != result.account.GetExternalSubject() {
		t.Errorf("external subject = %q, want %q", resp.GetAccount().GetExternalSubject(), result.account.GetExternalSubject())
	}
	// And again with the state the check handed back: the token stays valid.
	requireStatus(t, checkAccount(t, p, resp.GetAccount()), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
}

// Turning Request offline access off stops new refresh tokens, but a stored
// one is redeemed until the person's next sign-in, so Google's rules for it
// hold until then.
func TestGoogleOfflineAccessTurnedOff(t *testing.T) {
	idp := googleIdP(t)
	cfg := withLifetime(baseSettings(idp), "180d")
	account := signIn(t, newGoogleProvider(t, idp, cfg), idp, "alice").account
	requireAccount(t, account)
	cfg.connection["request_offline_access"] = false
	p := newGoogleProvider(t, idp, cfg)

	t.Run("a refresh restarts the lifetime", func(t *testing.T) {
		resp := checkAccount(t, p, withStateFields(t, account, issuedAgo(170*day)))
		requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
		issued := unixField(resp.GetAccount().GetRefreshState().GetFields()[refreshIssuedAt])
		if time.Since(issued) > time.Minute {
			t.Errorf("refresh_issued_at = %v after a successful refresh, want about now", issued)
		}
	})
	t.Run("another client does not present the token", func(t *testing.T) {
		cfg := withLifetime(baseSettings(idp), "180d")
		cfg.connection["request_offline_access"], cfg.connection["client_id"] = false, "silo-new"
		tokens := tokenCount(idp)
		requireStatus(t, checkAccount(t, newGoogleProvider(t, idp, cfg), account),
			pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
		if tokenCount(idp) != tokens {
			t.Error("the old client's refresh token was presented for the new client")
		}
	})
	t.Run("the next sign-in asks for no refresh token and drops the stored one", func(t *testing.T) {
		result := signIn(t, p, idp, "alice")
		requireAccount(t, result.account)
		if query := mustQuery(t, result.init.GetAuthorizeUrl()); query.Has("access_type") {
			t.Errorf("sent access_type=%q", query.Get("access_type"))
		}
		requireStateKeys(t, result.account.GetRefreshState(), refreshIDToken, refreshSubject)
	})
	t.Run("a refusal after a lost answer is a revocation", func(t *testing.T) {
		idp.Revoke()
		lost := withStateFields(t, account, func(fields map[string]any) { fields[refreshUncertain] = true })
		requireStatus(t, checkAccount(t, p, lost), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED)
	})
}

func TestGoogleSignInWithoutRefreshTokenKeepsStoredState(t *testing.T) {
	idp := googleIdP(t)
	p := newGoogleProvider(t, idp, baseSettings(idp))
	first := signIn(t, p, idp, "alice").account
	requireAccount(t, first)
	if storedRefreshToken(first) == "" {
		t.Fatal("the consent sign-in kept no refresh token")
	}

	// alice has consented, so Google returns no refresh token now.
	second := signIn(t, p, idp, "alice")
	requireAccount(t, second.account)
	if mustQuery(t, second.init.GetAuthorizeUrl()).Has("prompt") || second.account.GetRefreshState() != nil {
		t.Fatal("an ordinary repeat sign-in forced consent or replaced the stored grant")
	}
	requireStatus(t, checkAccount(t, p, first), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
}

func TestGoogleExplicitConsentDoesNotKeepStaleToken(t *testing.T) {
	idp := googleIdP(t)
	cfg := baseSettings(idp)
	p := newGoogleProvider(t, idp, cfg)
	first := signIn(t, p, idp, "alice").account
	requireAccount(t, first)
	idp.Revoke()
	idp.Set(func(idp *oidctest.IdP) { idp.OmitRefreshToken = true })
	cfg.connection["prompt"] = "consent"
	p = newGoogleProvider(t, idp, cfg)
	next := signIn(t, p, idp, "alice").account
	requireAccount(t, next)
	requireStateKeys(t, next.GetRefreshState(), refreshIDToken, refreshSubject)
	requireStatus(t, checkAccount(t, p, next), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
}

func TestGooglePrompt(t *testing.T) {
	for _, tt := range []struct {
		name, prompt, configured string
		linking, offline         bool
		want                     string
		fresh, wantErr           bool
	}{
		{"ordinary", "", "", false, true, "", false, false},
		{"link", "", "", true, true, "select_account consent", true, false},
		{"host login at link", "login", "", true, true, "select_account consent", true, false},
		{"link without offline access", "login", "", true, false, "select_account", true, false},
		{"explicit login", "login", "", false, true, "select_account", true, false},
		{"configured consent", "consent", "consent", false, true, "consent", false, false},
		{"consent survives switch", "select_account", "consent", false, true, "select_account consent", false, false},
		{"switch overrides login", "select_account", "login", false, true, "select_account", false, false},
		{"consent once", "login consent", "consent", true, true, "select_account consent", true, false},
		{"silent", "none", "consent", false, true, "none", false, false},
		{"silent linking", "none", "consent", true, true, "", false, true},
		{"unknown Google prompt", "create", "", false, true, "", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{Issuer: oidc.GoogleIssuer, Prompt: tt.configured, RequestOfflineAccess: tt.offline}
			got, fresh, err := cfg.googlePrompt(tt.prompt, tt.linking)
			if got != tt.want || fresh != tt.fresh || (err != nil) != tt.wantErr {
				t.Errorf("prompt=%q fresh=%v error=%v, want %q fresh=%v error=%v", got, fresh, err, tt.want, tt.fresh, tt.wantErr)
			}
		})
	}
}

func TestGoogleConsentPrompts(t *testing.T) {
	t.Run("a relink after an unlink asks for consent and gets a refresh token", func(t *testing.T) {
		// Unlinking deletes Silo's stored state, but alice's grant at Google
		// remains, so only a sign-in with consent brings a token. Silo
		// refuses a linking sign-in for an identity the account still
		// holds, so this covers only an unlinked account.
		idp := googleIdP(t)
		p := newGoogleProvider(t, idp, baseSettings(idp))
		requireAccount(t, signIn(t, p, idp, "alice").account)
		idp.Set(func(idp *oidctest.IdP) {
			idp.MutateIDToken = func(claims map[string]any) { claims["auth_time"] = claims["iat"] }
		})
		linked := signInWith(t, p, idp, "alice", &pluginv1.InitAuthorizeRequest{Linking: true, Prompt: "login"})
		requireAccount(t, linked.account)
		query := mustQuery(t, linked.init.GetAuthorizeUrl())
		if got := query.Get("prompt"); got != "select_account consent" {
			t.Errorf("linking prompt = %q, want select_account consent", got)
		}
		if query.Get("claims") != `{"id_token":{"auth_time":{"essential":true}}}` {
			t.Error("linking did not request auth_time in the ID token")
		}
		if storedRefreshToken(linked.account) == "" {
			t.Fatal("the linking sign-in kept no refresh token")
		}
		requireStatus(t, checkAccount(t, p, linked.account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	})
	t.Run("Prompt consent survives the host's prompt", func(t *testing.T) {
		idp := googleIdP(t)
		cfg := baseSettings(idp)
		cfg.connection["prompt"] = "consent"
		p := newGoogleProvider(t, idp, cfg)
		requireAccount(t, signIn(t, p, idp, "alice").account)
		switched := signInWith(t, p, idp, "alice", &pluginv1.InitAuthorizeRequest{Prompt: "select_account"})
		requireAccount(t, switched.account)
		if got := mustQuery(t, switched.init.GetAuthorizeUrl()).Get("prompt"); got != "select_account consent" {
			t.Errorf("prompt = %q, want %q", got, "select_account consent")
		}
		if storedRefreshToken(switched.account) == "" {
			t.Fatal("a sign-in with consent kept no refresh token")
		}
	})
	t.Run("other issuers keep the host's prompt and get no access_type", func(t *testing.T) {
		idp := newIdP(t)
		cfg := baseSettings(idp)
		cfg.connection["prompt"] = "consent"
		p := newProvider(t, cfg)
		result := signInWith(t, p, idp, "alice", &pluginv1.InitAuthorizeRequest{Linking: true, Prompt: "login"})
		query := mustQuery(t, result.init.GetAuthorizeUrl())
		if query.Get("prompt") != "login" || query.Has("access_type") {
			t.Errorf("prompt = %q, access_type = %q; want login and none", query.Get("prompt"), query.Get("access_type"))
		}
	})
}

func TestGoogleFreshLoginRequiresSignedAuthTime(t *testing.T) {
	idp := googleIdP(t)
	cfg := baseSettings(idp)
	cfg.connection["request_offline_access"] = false
	p := newGoogleProvider(t, idp, cfg)
	for _, tt := range []struct {
		name       string
		authTime   any
		wantDetail string
	}{
		{"missing", nil, "auth_time is missing"},
		{"invalid", "now", "auth_time is invalid"},
		{"existing session", time.Now().Add(-time.Minute).Unix(), "auth_time is older than this sign-in"},
		{"future", time.Now().Add(time.Hour).Unix(), "auth_time is invalid"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp.Set(func(idp *oidctest.IdP) {
				idp.MutateIDToken = func(claims map[string]any) {
					if tt.authTime != nil {
						claims["auth_time"] = tt.authTime
					}
				}
			})
			for _, req := range []*pluginv1.InitAuthorizeRequest{{Linking: true}, {Prompt: "login"}} {
				result := signInWith(t, p, idp, "alice", req)
				requireDenial(t, result.account, pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS, tt.wantDetail)
				query := mustQuery(t, result.init.GetAuthorizeUrl())
				if query.Get("prompt") != "select_account" || !query.Has("claims") || query.Has("access_type") {
					t.Error("fresh login without offline access must request account selection and auth_time only")
				}
			}
		})
	}
	// A configured login prompt also requires a new session, unless Silo
	// explicitly overrides it to switch accounts.
	idp.Set(func(idp *oidctest.IdP) { idp.MutateIDToken = nil })
	cfg.connection["prompt"] = "login"
	p = newGoogleProvider(t, idp, cfg)
	requireDenial(t, signIn(t, p, idp, "alice").account, pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS, "auth_time")
	switched := signInWith(t, p, idp, "alice", &pluginv1.InitAuthorizeRequest{Prompt: "select_account"})
	requireAccount(t, switched.account)
	if mustQuery(t, switched.init.GetAuthorizeUrl()).Has("claims") {
		t.Error("account selection requested additional claims")
	}
}

// Google currently offers no PAR. If discovery advertises it, the login
// requirements must travel with the pushed request, never in the browser URL.
func TestGoogleLinkWithPushedAuthorization(t *testing.T) {
	idp := googleIdP(t)
	idp.Set(func(idp *oidctest.IdP) {
		idp.PAR = true
		idp.MutateIDToken = func(claims map[string]any) { claims["auth_time"] = claims["iat"] }
	})
	p := newGoogleProvider(t, idp, baseSettings(idp))
	result := signInWith(t, p, idp, "alice", &pluginv1.InitAuthorizeRequest{Linking: true, Prompt: "login"})
	requireAccount(t, result.account)
	if !slices.Equal(queryKeys(t, result.init.GetAuthorizeUrl()), []string{"client_id", "request_uri"}) {
		t.Error("unexpected authorization parameters in the browser URL")
	}
	push := idp.LastPush().Form
	fields := result.init.GetProviderState().GetFields()
	if push.Get("prompt") != "select_account consent" || push.Get("access_type") != "offline" ||
		push.Get("claims") != `{"id_token":{"auth_time":{"essential":true}}}` ||
		push.Get("nonce") != fields[stateNonce].GetStringValue() || push.Get("state") != fields[stateState].GetStringValue() ||
		push.Get("code_challenge_method") != "S256" || push.Get("code_challenge") != oidc.S256Challenge(fields[stateCodeVerifier].GetStringValue()) {
		t.Error("the pushed request did not carry the complete Google linking parameters")
	}
}

func TestGoogleTestingCapSurvivesPublishing(t *testing.T) {
	idp := googleIdP(t)
	cfg := withMaxLifetime(withLifetime(baseSettings(idp), "180d"), "7d")
	p := newGoogleProvider(t, idp, cfg)
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	state := parseRefreshFields(account.GetRefreshState())
	if state.capAt.Sub(state.grantedAt) != 7*day || !state.expiresAt.IsZero() {
		t.Fatal("the Testing cap should be recorded separately from a provider expiry hint")
	}
	// A grant saved before the cap field was added picks it up at a check.
	legacy := withStateFields(t, account, func(fields map[string]any) { delete(fields, refreshCapAt) })
	updated := checkAccount(t, p, legacy)
	requireStatus(t, updated, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	if !parseRefreshFields(updated.GetAccount().GetRefreshState()).capAt.Equal(state.capAt) {
		t.Fatal("the existing grant did not pick up its absolute cap")
	}
	old := withStateFields(t, account, func(fields map[string]any) {
		grantedAgo(9 * day)(fields)
		issuedAgo(9 * day)(fields)
		fields[refreshCapAt] = float64(time.Now().Add(-2 * day).Unix())
	})
	published := newGoogleProvider(t, idp, withMaxLifetime(cfg, ""))
	// A success past the recorded cap proves the token outlived it.
	active := checkAccount(t, published, old)
	requireStatus(t, active, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	idp.Revoke()
	requireStatus(t, checkAccount(t, published, active.GetAccount()), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED)
	// If the first check after publishing finds an expired grant instead,
	// the previous cap still protects that person from a false revocation.
	expired := checkAccount(t, published, old)
	requireStatus(t, expired, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	requireStateKeys(t, expired.GetAccount().GetRefreshState(), refreshIDToken, refreshSubject)
	requireStatus(t, checkAccount(t, published, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED)
}

// Google's refresh tokens expire after six months without use, and Google
// documents no rotation, so Refresh token lifetime counts from the last
// successful refresh.
func TestGoogleRefreshLifetimeCountsFromLastRefresh(t *testing.T) {
	idp := googleIdP(t)
	p := newGoogleProvider(t, idp, withLifetime(baseSettings(idp), "180d"))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	// The consent sign-in was 200 days ago.
	old := withStateFields(t, account, func(fields map[string]any) {
		issuedAgo(200 * day)(fields)
		grantedAgo(200 * day)(fields)
	})

	resp := checkAccount(t, p, old)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	issued := unixField(resp.GetAccount().GetRefreshState().GetFields()[refreshIssuedAt])
	if time.Since(issued) > time.Minute {
		t.Fatalf("refresh_issued_at = %v after a successful refresh, want about now", issued)
	}
	granted := unixField(resp.GetAccount().GetRefreshState().GetFields()[refreshGrantedAt])
	if time.Since(granted) < 199*day {
		t.Errorf("refresh_granted_at moved to %v; it counts from sign-in", granted)
	}

	idp.Revoke()
	// Refused right after a successful refresh: a revocation.
	requireStatus(t, checkAccount(t, p, resp.GetAccount()), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED)
	// Never refreshed since the consent sign-in 200 days ago: expiry.
	requireStatus(t, checkAccount(t, p, old), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
}

func TestGoogleConnectionTestMessage(t *testing.T) {
	idp := googleIdP(t)
	p := googleProvider(idp)
	// offline_access typed into Scopes is dropped, so nothing unadvertised
	// is requested.
	typed := baseSettings(idp)
	typed.connection["scopes"] = "openid email profile offline_access"
	blank := stepsByID(runTest(t, p, typed))[stepScopes].GetMessage()
	for _, want := range []string{"access_type=offline", "Leave Prompt on Provider default", "Prompt to consent", "set it to 180d", "Session age claims"} {
		if !strings.Contains(blank, want) {
			t.Errorf("scopes message lacks %q: %q", want, blank)
		}
	}
	if strings.Contains(blank, "Not advertised") {
		t.Errorf("scopes message reports a scope Google does not advertise: %q", blank)
	}
	set := stepsByID(runTest(t, p, withMaxLifetime(withLifetime(baseSettings(idp), "180d"), "90d")))[stepScopes].GetMessage()
	for _, want := range []string{"Refresh token lifetime is 180d", "Refresh token absolute lifetime is 90d"} {
		if !strings.Contains(set, want) {
			t.Errorf("scopes message lacks %q: %q", want, set)
		}
	}
}

// Google sends refresh_token_expires_in for a token with a fixed end. It is a
// lifetime hint with Google's method alone.
func TestGoogleRefreshTokenExpiresIn(t *testing.T) {
	t.Run("Google: the hint makes a refusal inside it a revocation", func(t *testing.T) {
		idp := googleIdP(t)
		idp.Set(func(idp *oidctest.IdP) { idp.RefreshTokenExpiresIn = 3600 })
		p := newGoogleProvider(t, idp, baseSettings(idp))
		account := signIn(t, p, idp, "alice").account
		requireAccount(t, account)
		expires := unixField(account.GetRefreshState().GetFields()[refreshExpiresAt])
		if until := time.Until(expires); until < 59*time.Minute || until > 61*time.Minute {
			t.Fatalf("refresh_expires_at = %v, want about an hour from now", expires)
		}
		idp.Revoke()
		requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED)
	})
	t.Run("another issuer: the field is not read", func(t *testing.T) {
		idp := newIdP(t)
		idp.Set(func(idp *oidctest.IdP) { idp.RefreshTokenExpiresIn = 3600 })
		p := newProvider(t, baseSettings(idp))
		account := signIn(t, p, idp, "alice").account
		requireAccount(t, account)
		requireStateKeys(t, account.GetRefreshState(), refreshToken, refreshIssuedAt, refreshGrantedAt, refreshIDToken, refreshSubject)
		idp.Revoke()
		requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	})
}

// Google documents no rotation, so a refresh whose answer was lost is taken
// to leave the stored token valid, and a later refusal inside the lifetime
// is still a revocation.
func TestGoogleLostRefreshAnswerKeepsRevocations(t *testing.T) {
	idp := googleIdP(t)
	p := newGoogleProvider(t, idp, withLifetime(baseSettings(idp), "180d"))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	idp.Set(func(idp *oidctest.IdP) { idp.LoseRefreshResponse = 502 })
	lost := checkAccount(t, p, account)
	requireStatus(t, lost, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
	if !lost.GetAccount().GetRefreshState().GetFields()[refreshUncertain].GetBoolValue() {
		t.Fatal("a lost refresh answer did not mark the state uncertain")
	}
	idp.Set(func(idp *oidctest.IdP) { idp.LoseRefreshResponse = 0 })
	idp.Revoke()
	requireStatus(t, checkAccount(t, p, lost.GetAccount()), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED)
}

// Silo does not know a check's outcome until an answer settles it, and counts
// the next refusal as unsupported until then. An answer with a refresh_state
// settles it, so a check that could not redeem the token hands it back, or an
// outage would hide a revocation that follows it.
func TestGoogleUnredeemedTokenIsHandedBack(t *testing.T) {
	tests := []struct {
		name    string
		outage  func(*oidctest.IdP)
		change  func(connection map[string]any)
		timeout time.Duration
	}{
		{name: "signing keys do not load", outage: func(idp *oidctest.IdP) { idp.JWKSStatus = 503 }},
		{name: "signing keys hang", outage: func(idp *oidctest.IdP) { idp.JWKSDelay = time.Minute }, timeout: 2 * time.Second},
		{name: "client secret refused", outage: func(idp *oidctest.IdP) { idp.ClientSecret = "rotated-at-google" }},
		{name: "settings incomplete", change: func(connection map[string]any) { connection["client_id"] = "" }},
		{name: "too little time left", timeout: minRefreshBudget - time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idp := googleIdP(t)
			account := signIn(t, newGoogleProvider(t, idp, baseSettings(idp)), idp, "alice").account
			requireAccount(t, account)
			cfg := baseSettings(idp)
			if tt.change != nil {
				tt.change(cfg.connection)
			}
			// A new provider holds no signing keys, so the check loads them.
			p := newGoogleProvider(t, idp, cfg)
			if tt.outage != nil {
				idp.Set(tt.outage)
			}
			ctx, cancel := context.WithTimeout(context.Background(), cmp.Or(tt.timeout, time.Minute))
			defer cancel()
			resp := checkAccountCtx(t, ctx, p, account)
			if ctx.Err() != nil {
				t.Error("the answer came after Silo stopped waiting for it")
			}
			requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
			if got, want := storedRefreshToken(resp.GetAccount()), storedRefreshToken(account); got != want {
				t.Errorf("refresh token in the answer = %q, want the stored one", got)
			}
		})
	}
	t.Run("another issuer may have rotated it: no state", func(t *testing.T) {
		idp := newIdP(t)
		account := signIn(t, newProvider(t, baseSettings(idp)), idp, "alice").account
		requireAccount(t, account)
		p := newProvider(t, baseSettings(idp))
		idp.Set(func(idp *oidctest.IdP) { idp.JWKSStatus = 503 })
		resp := checkAccount(t, p, account)
		requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
		if state := resp.GetAccount().GetRefreshState(); state != nil {
			t.Errorf("refresh_state = %v, want none", state.AsMap())
		}
	})
}

// A sign-in without a refresh token leaves the stored one in place, so it can
// outlive a change of client ID. Only the client a refresh token was issued to
// can redeem it: presenting it as another would read as an outage, which never
// ends the sessions, or as a revocation nobody made.
func TestGoogleClientChangeStopsUsingTheOldToken(t *testing.T) {
	idp := googleIdP(t)
	oldClient := withLifetime(baseSettings(idp), "180d")
	account := signIn(t, newGoogleProvider(t, idp, oldClient), idp, "alice").account
	requireAccount(t, account)

	// Another client in the same Google Cloud project: alice's consent covers
	// it, so signing in again brings no refresh token.
	oldID := idp.ClientID
	idp.Set(func(idp *oidctest.IdP) { idp.ClientID = "silo-new" })
	p := newGoogleProvider(t, idp, withLifetime(baseSettings(idp), "180d"))
	if state := signIn(t, p, idp, "alice").account.GetRefreshState(); state != nil {
		t.Fatalf("an ordinary sign-in after consent sent refresh_state %v", state.AsMap())
	}
	tokens := tokenCount(idp)
	resp := checkAccount(t, p, account)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	if tokenCount(idp) != tokens {
		t.Error("the old client's refresh token was presented for the new client")
	}

	t.Run("a sign-in with consent makes the account checkable again", func(t *testing.T) {
		cfg := withLifetime(baseSettings(idp), "180d")
		cfg.connection["prompt"] = "consent"
		p := newGoogleProvider(t, idp, cfg)
		fresh := signIn(t, p, idp, "alice").account
		requireAccount(t, fresh)
		requireStatus(t, checkAccount(t, p, fresh), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	})
	t.Run("putting the client ID back resumes the checks", func(t *testing.T) {
		// The token was kept, so a mistaken client ID costs no one theirs.
		idp.Set(func(idp *oidctest.IdP) { idp.ClientID = oldID })
		requireStatus(t, checkAccount(t, newGoogleProvider(t, idp, oldClient), resp.GetAccount()),
			pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	})
}

// Google's refresh token means nothing to another provider. After a change of
// issuer, presenting it would hand it to that provider, and the refusal would
// read as a revocation nobody made.
func TestGoogleTokenIsNotSentToAnotherIssuer(t *testing.T) {
	for _, iss := range []string{"exact", "schemeless"} {
		t.Run(iss+" iss in the stored ID token", func(t *testing.T) {
			google := googleIdP(t)
			if iss == "schemeless" {
				bare := strings.TrimPrefix(google.Issuer, "https://")
				google.Set(func(idp *oidctest.IdP) {
					idp.MutateIDToken = func(claims map[string]any) { claims["iss"] = bare }
				})
			}
			p := newGoogleProvider(t, google, withLifetime(baseSettings(google), "180d"))
			account := signIn(t, p, google, "alice").account
			requireAccount(t, account)

			other := newIdP(t)
			if err := p.Configure(context.Background(), withLifetime(baseSettings(other), "30d").entries(t)); err != nil {
				t.Fatal(err)
			}
			resp := checkAccount(t, p, account)
			requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
			if tokenCount(other) != 0 {
				t.Error("Google's refresh token was presented to the new issuer")
			}

			// The token was kept, so changing the issuer back resumes the checks.
			if err := p.Configure(context.Background(), withLifetime(baseSettings(google), "180d").entries(t)); err != nil {
				t.Fatal(err)
			}
			requireStatus(t, checkAccount(t, p, resp.GetAccount()), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
		})
	}
}

// Google refuses a refresh with these errors for as long as the account may
// not use Silo's client. Read as an outage, they would let the sessions slide
// without end.
func TestGoogleRestrictionIsNotAnOutage(t *testing.T) {
	for _, code := range []string{"admin_policy_enforced", "org_internal", "access_denied"} {
		t.Run(code, func(t *testing.T) {
			idp := googleIdP(t)
			p := newGoogleProvider(t, idp, withLifetime(baseSettings(idp), "180d"))
			account := signIn(t, p, idp, "alice").account
			requireAccount(t, account)
			idp.Set(func(idp *oidctest.IdP) { idp.RefreshError = code })
			restricted := checkAccount(t, p, account)
			requireStatus(t, restricted, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
			// The token was kept, so checks resume once the restriction is lifted.
			idp.Set(func(idp *oidctest.IdP) { idp.RefreshError = "" })
			requireStatus(t, checkAccount(t, p, restricted.GetAccount()), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
		})
	}
}

// Google documents iss as "https://accounts.google.com or
// accounts.google.com". The account key keeps the exact issuer either way.
func TestGoogleSchemelessIssuer(t *testing.T) {
	schemeless := func(idp *oidctest.IdP) func(map[string]any) {
		bare := strings.TrimPrefix(idp.Issuer, "https://")
		return func(claims map[string]any) { claims["iss"] = bare }
	}
	t.Run("Google: accepted, and the account key keeps the exact issuer", func(t *testing.T) {
		idp := googleIdP(t)
		idp.Set(func(idp *oidctest.IdP) { idp.MutateIDToken = schemeless(idp) })
		p := newGoogleProvider(t, idp, baseSettings(idp))
		account := signIn(t, p, idp, "alice").account
		requireAccount(t, account)
		if want := idp.Issuer + "|alice-sub"; account.GetExternalSubject() != want {
			t.Fatalf("external subject = %q, want %q", account.GetExternalSubject(), want)
		}
		// A refreshed ID token in the same form.
		requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
		// No ID token on refresh: the stored one's iss is reused.
		idp.Set(func(idp *oidctest.IdP) { idp.OmitIDTokenOnRefresh = true })
		requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	})
	t.Run("Google with offline access off: accepted too", func(t *testing.T) {
		idp := googleIdP(t)
		idp.Set(func(idp *oidctest.IdP) { idp.MutateIDToken = schemeless(idp) })
		cfg := baseSettings(idp)
		cfg.connection["request_offline_access"] = false
		p := newGoogleProvider(t, idp, cfg)
		account := signIn(t, p, idp, "alice").account
		requireAccount(t, account)
		if want := idp.Issuer + "|alice-sub"; account.GetExternalSubject() != want {
			t.Fatalf("external subject = %q, want %q", account.GetExternalSubject(), want)
		}
	})
	t.Run("another issuer: refused", func(t *testing.T) {
		idp := newIdP(t)
		idp.Set(func(idp *oidctest.IdP) { idp.MutateIDToken = schemeless(idp) })
		p := newProvider(t, baseSettings(idp))
		requireDenial(t, signIn(t, p, idp, "alice").account, pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS, "does not match the issuer")
	})
}
