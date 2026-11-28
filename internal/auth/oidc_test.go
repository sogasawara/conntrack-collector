package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func makeTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	clmBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal jwt claims: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(clmBytes) + ".fakesig"
}

func TestOIDCConfigValidation(t *testing.T) {
	base := OIDCConfig{
		Enabled:      true,
		Provider:     "google",
		ClientID:     "cid",
		ClientSecret: "csec",
		RedirectURL:  "https://router.example.com:8443/auth/oidc/callback",
	}

	// Fails closed without any allowlist.
	if _, err := NewOIDCProvider(base, &Manager{}); err == nil {
		t.Fatalf("expected error when no allowlist is configured")
	}

	// Fails on insecure http:// non-localhost redirect URL.
	badRedirect := base
	badRedirect.RedirectURL = "http://router.example.com:8443/auth/oidc/callback"
	badRedirect.AllowedEmails = []string{"user@example.com"}
	if _, err := NewOIDCProvider(badRedirect, &Manager{}); err == nil {
		t.Fatalf("expected error for non-localhost http redirect_url")
	}

	// OIDC-only Manager (no local password) succeeds when allowlist is set.
	validOIDC := base
	validOIDC.AllowedDomains = []string{"example.com"}
	mgr, err := NewManager(Config{
		Username:   "admin",
		SessionTTL: "1h",
		OIDC:       validOIDC,
	}, true, []byte("login"))
	if err != nil {
		t.Fatalf("expected OIDC-only Manager to succeed, got: %v", err)
	}
	if !mgr.enabled || mgr.localEnabled || mgr.oidc == nil {
		t.Fatalf("unexpected Manager state: enabled=%v local=%v oidc=%v", mgr.enabled, mgr.localEnabled, mgr.oidc != nil)
	}
	if mgr.oidc.cfg.IssuerURL != "https://accounts.google.com" {
		t.Fatalf("expected google default issuer URL, got %q", mgr.oidc.cfg.IssuerURL)
	}
}

func TestOIDCEndToEndPKCEAndAuthorization(t *testing.T) {
	var providerSrv *httptest.Server
	var currentEmail string
	var currentVerified any
	var currentGroups []string
	var overrideNonce string
	userinfoSub := "user-123"

	var lastChallenge string
	var lastNonce string

	// tokenSigner signs the id_tokens; publishedKeys is what the provider's
	// JWKS endpoint serves. They differ only when a test makes them.
	tokenSigner := newRSASigner(t, "key-1")
	publishedKeys := []jsonWebKey{tokenSigner.jwk()}

	providerMux := http.NewServeMux()
	providerMux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(oidcDiscovery{
			Issuer:                providerSrv.URL,
			AuthorizationEndpoint: providerSrv.URL + "/authorize",
			TokenEndpoint:         providerSrv.URL + "/token",
			UserinfoEndpoint:      providerSrv.URL + "/userinfo",
			JWKSURI:               providerSrv.URL + "/jwks",
		})
	})
	providerMux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jwkSet{Keys: publishedKeys})
	})
	providerMux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse token form: %v", err)
			http.Error(w, "invalid_request", http.StatusBadRequest)
			return
		}
		verifier := r.FormValue("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		if gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:]); gotChallenge != lastChallenge {
			t.Errorf("PKCE code_verifier mismatch: got %s, want %s", gotChallenge, lastChallenge)
			http.Error(w, "invalid_grant", http.StatusBadRequest)
			return
		}
		if r.FormValue("client_id") != "test-client" || r.FormValue("client_secret") != "test-secret" {
			http.Error(w, "invalid_client", http.StatusUnauthorized)
			return
		}

		nonce := lastNonce
		if overrideNonce != "" {
			nonce = overrideNonce
		}
		idTok := tokenSigner.sign(t, "RS256", map[string]any{
			"iss":   providerSrv.URL,
			"aud":   "test-client",
			"exp":   time.Now().Add(5 * time.Minute).Unix(),
			"iat":   time.Now().Unix(),
			"nonce": nonce,
			"sub":   "user-123",
			"email": currentEmail,
		})
		_ = json.NewEncoder(w).Encode(oidcTokenResponse{
			AccessToken: "access-tok-123",
			IDToken:     idTok,
			TokenType:   "Bearer",
		})
	})
	providerMux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access-tok-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(oidcUserInfo{
			Subject:       userinfoSub,
			Email:         currentEmail,
			EmailVerified: currentVerified,
			Groups:        currentGroups,
		})
	})

	providerSrv = httptest.NewTLSServer(providerMux)
	defer providerSrv.Close()

	var appSrv *httptest.Server
	authMgr, err := NewManager(Config{
		Username:   "admin",
		SessionTTL: "1h",
		OIDC: OIDCConfig{
			Enabled:        true,
			Provider:       "okta",
			DisplayName:    "Okta",
			IssuerURL:      providerSrv.URL,
			ClientID:       "test-client",
			ClientSecret:   "test-secret",
			RedirectURL:    "https://127.0.0.1/auth/oidc/callback",
			AllowedEmails:  []string{"alice@example.com"},
			AllowedDomains: []string{"allowed-corp.com"},
			AllowedGroups:  []string{"net-admins"},
		},
	}, true, []byte("login"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	authMgr.oidc.httpClient = providerSrv.Client()

	appSrv = httptest.NewTLSServer(authMgr.Handler(testProtectedHandler(77)))
	defer appSrv.Close()
	authMgr.oidc.cfg.RedirectURL = appSrv.URL + "/auth/oidc/callback"

	jar, _ := cookiejar.New(nil)
	client := appSrv.Client()
	client.Jar = jar
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// 1. /auth/config reports OIDC-only with Okta display name
	resp, err := client.Get(appSrv.URL + "/auth/config")
	if err != nil {
		t.Fatalf("GET /auth/config: %v", err)
	}
	var authCfg struct {
		LocalEnabled    bool   `json:"local_enabled"`
		OIDCEnabled     bool   `json:"oidc_enabled"`
		OIDCDisplayName string `json:"oidc_display_name"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&authCfg)
	resp.Body.Close()
	if authCfg.LocalEnabled || !authCfg.OIDCEnabled || authCfg.OIDCDisplayName != "Okta" {
		t.Fatalf("unexpected /auth/config response: %+v", authCfg)
	}

	startAndCallback := func() *http.Response {
		loginResp, err := client.Get(appSrv.URL + "/auth/oidc/login")
		if err != nil {
			t.Fatalf("GET /auth/oidc/login: %v", err)
		}
		loginResp.Body.Close()
		if loginResp.StatusCode != http.StatusFound {
			t.Fatalf("expected 302 from /auth/oidc/login, got %d", loginResp.StatusCode)
		}
		loc, err := url.Parse(loginResp.Header.Get("Location"))
		if err != nil {
			t.Fatalf("parse auth redirect: %v", err)
		}
		q := loc.Query()
		lastChallenge = q.Get("code_challenge")
		lastNonce = q.Get("nonce")
		if q.Get("code_challenge_method") != "S256" || lastChallenge == "" || lastNonce == "" {
			t.Fatalf("missing PKCE/nonce query params: %v", q)
		}
		cbURL := appSrv.URL + "/auth/oidc/callback?code=auth-code-1&state=" + url.QueryEscape(q.Get("state"))
		cbResp, err := client.Get(cbURL)
		if err != nil {
			t.Fatalf("GET callback: %v", err)
		}
		cbResp.Body.Close()
		return cbResp
	}

	// 2. Unverified email is rejected even if email matches allowlist
	currentEmail = "alice@example.com"
	currentVerified = false
	currentGroups = nil
	cbResp := startAndCallback()
	if cbResp.StatusCode != http.StatusFound || !strings.Contains(cbResp.Header.Get("Location"), "error=sso_unauthorized") {
		t.Fatalf("expected unverified email rejection, got %d (%s)", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}

	// 3. Unlisted verified email is rejected
	currentEmail = "stranger@gmail.com"
	currentVerified = true
	cbResp = startAndCallback()
	if cbResp.StatusCode != http.StatusFound || !strings.Contains(cbResp.Header.Get("Location"), "error=sso_unauthorized") {
		t.Fatalf("expected stranger rejection, got %d (%s)", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}

	// 4. Nonce mismatch in id_token is rejected
	currentEmail = "alice@example.com"
	currentVerified = true
	overrideNonce = "wrong-nonce"
	cbResp = startAndCallback()
	overrideNonce = ""
	if cbResp.StatusCode != http.StatusFound || !strings.Contains(cbResp.Header.Get("Location"), "error=sso_error") {
		t.Fatalf("expected nonce mismatch rejection, got %d (%s)", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}

	// 5. Verified user matching allowed_domains succeeds and can query /api/stats
	currentEmail = "bob@allowed-corp.com"
	currentVerified = true
	cbResp = startAndCallback()
	if cbResp.StatusCode != http.StatusSeeOther || cbResp.Header.Get("Location") != "/" {
		t.Fatalf("expected 303 -> / on valid OIDC login, got %d (%s)", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}

	statsResp, err := client.Get(appSrv.URL + "/api/stats")
	if err != nil {
		t.Fatalf("GET /api/stats after OIDC: %v", err)
	}
	var stats testStats
	_ = json.NewDecoder(statsResp.Body).Decode(&stats)
	statsResp.Body.Close()
	if statsResp.StatusCode != http.StatusOK || stats.TotalFlows != 77 {
		t.Fatalf("expected 200 and TotalFlows=77 after OIDC login, got %d and %+v", statsResp.StatusCode, stats)
	}

	// 6. Group-authorized user succeeds even without email domain match
	jar2, _ := cookiejar.New(nil)
	client.Jar = jar2
	currentEmail = "ops@other.org"
	currentVerified = true
	currentGroups = []string{"net-admins"}
	cbResp = startAndCallback()
	if cbResp.StatusCode != http.StatusSeeOther || cbResp.Header.Get("Location") != "/" {
		t.Fatalf("expected group-authorized user to succeed, got %d (%s)", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}

	// 7. Userinfo whose sub is missing or differs from the id_token sub is rejected,
	// even for an otherwise-authorized user.
	for _, badSub := range []string{"", "someone-else"} {
		jar3, _ := cookiejar.New(nil)
		client.Jar = jar3
		userinfoSub = badSub
		cbResp = startAndCallback()
		if cbResp.StatusCode != http.StatusFound || !strings.Contains(cbResp.Header.Get("Location"), "error=sso_error") {
			t.Fatalf("expected userinfo sub %q to be rejected, got %d (%s)", badSub, cbResp.StatusCode, cbResp.Header.Get("Location"))
		}
		statsResp, err := client.Get(appSrv.URL + "/api/stats")
		if err != nil {
			t.Fatalf("GET /api/stats after rejected login: %v", err)
		}
		statsResp.Body.Close()
		if statsResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected no session after sub %q rejection, got %d", badSub, statsResp.StatusCode)
		}
	}
	userinfoSub = "user-123"

	// 8. An id_token signed by a key the provider does not publish is rejected
	// for an otherwise-authorized user, and no session is created.
	jar4, _ := cookiejar.New(nil)
	client.Jar = jar4
	currentEmail = "bob@allowed-corp.com"
	currentGroups = nil
	publishedSigner := tokenSigner
	tokenSigner = newRSASigner(t, "key-1")
	cbResp = startAndCallback()
	if cbResp.StatusCode != http.StatusFound || !strings.Contains(cbResp.Header.Get("Location"), "error=sso_error") {
		t.Fatalf("expected forged signature rejection, got %d (%s)", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}
	statsResp, err = client.Get(appSrv.URL + "/api/stats")
	if err != nil {
		t.Fatalf("GET /api/stats after forged token: %v", err)
	}
	statsResp.Body.Close()
	if statsResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected no session after forged token, got %d", statsResp.StatusCode)
	}
	tokenSigner = publishedSigner

	// 9. After the provider rotates its signing key, login keeps working
	// without a restart.
	tokenSigner = newRSASigner(t, "key-2")
	publishedKeys = []jsonWebKey{tokenSigner.jwk()}
	cbResp = startAndCallback()
	if cbResp.StatusCode != http.StatusSeeOther || cbResp.Header.Get("Location") != "/" {
		t.Fatalf("expected login to survive key rotation, got %d (%s)", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}
}

func TestOIDCIDTokenRequiredClaims(t *testing.T) {
	mgr, err := NewManager(Config{
		Username:   "admin",
		SessionTTL: "1h",
		OIDC: OIDCConfig{
			Enabled:       true,
			IssuerURL:     "https://idp.example.com",
			ClientID:      "cid",
			ClientSecret:  "csec",
			RedirectURL:   "https://router.example.com/auth/oidc/callback",
			AllowedEmails: []string{"alice@example.com"},
		},
	}, true, []byte("login"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	valid := func() map[string]any {
		return map[string]any{
			"iss":   "https://idp.example.com",
			"aud":   "cid",
			"exp":   time.Now().Add(5 * time.Minute).Unix(),
			"iat":   time.Now().Unix(),
			"nonce": "n-1",
			"sub":   "user-123",
		}
	}
	if _, err := mgr.oidc.validateIDTokenClaims(makeTestJWT(t, valid()), "n-1"); err != nil {
		t.Fatalf("expected valid id_token to pass, got %v", err)
	}

	for name, mutate := range map[string]func(map[string]any){
		"missing exp": func(c map[string]any) { delete(c, "exp") },
		"expired":     func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"missing sub": func(c map[string]any) { delete(c, "sub") },
		"wrong aud":   func(c map[string]any) { c["aud"] = "another-client" },
		"wrong iss":   func(c map[string]any) { c["iss"] = "https://evil.example.com" },
		"missing iat": func(c map[string]any) { delete(c, "iat") },
		"future iat":  func(c map[string]any) { c["iat"] = time.Now().Add(time.Hour).Unix() },
		"future nbf":  func(c map[string]any) { c["nbf"] = time.Now().Add(time.Hour).Unix() },
		"wrong azp":   func(c map[string]any) { c["azp"] = "another-client" },
		"multiple aud without azp": func(c map[string]any) {
			c["aud"] = []string{"cid", "another-client"}
		},
		"multiple aud with another azp": func(c map[string]any) {
			c["aud"] = []string{"cid", "another-client"}
			c["azp"] = "another-client"
		},
	} {
		claims := valid()
		mutate(claims)
		if _, err := mgr.oidc.validateIDTokenClaims(makeTestJWT(t, claims), "n-1"); err == nil {
			t.Errorf("expected id_token with %s to be rejected", name)
		}
	}

	// Time claims tolerate small clock drift and fractional values, and azp
	// naming this client is fine with one audience or several.
	for name, mutate := range map[string]func(map[string]any){
		"iat slightly ahead": func(c map[string]any) { c["iat"] = time.Now().Add(30 * time.Second).Unix() },
		"fractional iat":     func(c map[string]any) { c["iat"] = float64(time.Now().Unix()) + 0.5 },
		"past nbf":           func(c map[string]any) { c["nbf"] = time.Now().Add(-time.Minute).Unix() },
		"own azp":            func(c map[string]any) { c["azp"] = "cid" },
		"multiple aud with own azp": func(c map[string]any) {
			c["aud"] = []string{"cid", "another-client"}
			c["azp"] = "cid"
		},
	} {
		claims := valid()
		mutate(claims)
		if _, err := mgr.oidc.validateIDTokenClaims(makeTestJWT(t, claims), "n-1"); err != nil {
			t.Errorf("expected id_token with %s to pass, got %v", name, err)
		}
	}
}

func TestOIDCDiscoveryRejectsInsecureEndpoints(t *testing.T) {
	discover := func(mutate func(*oidcDiscovery)) error {
		var srv *httptest.Server
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			disc := oidcDiscovery{
				Issuer:                srv.URL,
				AuthorizationEndpoint: srv.URL + "/authorize",
				TokenEndpoint:         srv.URL + "/token",
				UserinfoEndpoint:      srv.URL + "/userinfo",
				JWKSURI:               srv.URL + "/jwks",
			}
			mutate(&disc)
			_ = json.NewEncoder(w).Encode(disc)
		}))
		defer srv.Close()

		mgr, err := NewManager(Config{
			Username:   "admin",
			SessionTTL: "1h",
			OIDC: OIDCConfig{
				Enabled:       true,
				IssuerURL:     srv.URL,
				ClientID:      "cid",
				ClientSecret:  "csec",
				RedirectURL:   "https://router.example.com/auth/oidc/callback",
				AllowedEmails: []string{"alice@example.com"},
			},
		}, true, []byte("login"))
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		mgr.oidc.httpClient = srv.Client()
		_, err = mgr.oidc.getDiscovery(t.Context())
		return err
	}

	if err := discover(func(*oidcDiscovery) {}); err != nil {
		t.Fatalf("expected a complete https discovery document to be accepted, got %v", err)
	}
	for name, mutate := range map[string]func(*oidcDiscovery){
		"http authorization_endpoint": func(d *oidcDiscovery) { d.AuthorizationEndpoint = "http://idp.example.com/authorize" },
		"http jwks_uri":               func(d *oidcDiscovery) { d.JWKSURI = "http://idp.example.com/jwks" },
		"missing jwks_uri":            func(d *oidcDiscovery) { d.JWKSURI = "" },
	} {
		if err := discover(mutate); err == nil {
			t.Errorf("expected discovery with %s to be rejected", name)
		}
	}
}
