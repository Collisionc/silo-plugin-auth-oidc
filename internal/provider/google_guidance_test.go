package provider

import (
	"strings"
	"testing"
)

func TestGoogleTestingLifetimeGuidance(t *testing.T) {
	idp := googleIdP(t)
	p := googleProvider(idp)
	const identity = "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile"
	const extra = identity + " https://www.googleapis.com/auth/drive.readonly"
	for _, tt := range []struct {
		name, scopes, maxLifetime string
		testingCap                bool
	}{
		{"standard scopes", "openid email profile", "", false},
		{"userinfo aliases", identity, "", false},
		{"extra scope without cap", extra, "", true},
		{"extra scope with cap", extra, "7d", true},
		{"scopes reduced with old cap", identity, "7d", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := withMaxLifetime(baseSettings(idp), tt.maxLifetime)
			cfg.connection["scopes"] = tt.scopes
			resp := runTest(t, p, cfg)
			if !resp.GetOk() {
				t.Fatalf("connection test failed: %+v", resp.GetSteps())
			}
			msg := stepsByID(resp)[stepScopes].GetMessage()
			for _, phrase := range []string{"External", "Testing"} {
				if strings.Contains(msg, phrase) != tt.testingCap {
					t.Errorf("want %q present=%v in %q", phrase, tt.testingCap, msg)
				}
			}
			wantSetCap := tt.testingCap && tt.maxLifetime == ""
			if strings.Contains(msg, "set Refresh token absolute lifetime to 7d") != wantSetCap {
				t.Errorf("want set-7d prompt=%v in %q", wantSetCap, msg)
			}
			if wantAtMost := tt.testingCap && tt.maxLifetime != ""; strings.Contains(msg, "at most 7d") != wantAtMost {
				t.Errorf("want at-most-7d note=%v in %q", wantAtMost, msg)
			}
			if !tt.testingCap && strings.Contains(msg, "Not advertised") {
				t.Errorf("identity scopes flagged as unknown: %q", msg)
			}
			if tt.testingCap || tt.maxLifetime != "" {
				if !strings.Contains(msg, "replaced or dropped") || strings.Contains(msg, "8 days") {
					t.Errorf("missing or unsafe advice on removing the cap: %q", msg)
				}
			}
		})
	}
}

func TestGoogleDisabledOfflineAccessGuidance(t *testing.T) {
	idp := googleIdP(t)
	cfg := baseSettings(idp)
	cfg.connection["request_offline_access"] = false
	msg := stepsByID(runTest(t, googleProvider(idp), cfg))[stepScopes].GetMessage()
	for _, want := range []string{"stored refresh token", "next sign-in", "absolute age limit", "Session age claims", "auth_time"} {
		if !strings.Contains(msg, want) {
			t.Errorf("scopes message lacks %q: %q", want, msg)
		}
	}
}

func TestGoogleScopeAliasesAreIssuerSpecific(t *testing.T) {
	idp := newIdP(t)
	cfg := baseSettings(idp)
	cfg.connection["scopes"] = "openid https://www.googleapis.com/auth/userinfo.email"
	msg := stepsByID(runTest(t, New(nil), cfg))[stepScopes].GetMessage()
	if !strings.Contains(msg, "Not advertised by the provider: https://www.googleapis.com/auth/userinfo.email") || strings.Contains(msg, "Testing") {
		t.Errorf("unexpected scope guidance for another issuer: %q", msg)
	}
}
