package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	oidcTxCookieName = "conntrack_collector_oidc_tx"
	oidcTxTTL        = 10 * time.Minute
	oidcCacheTTL     = time.Hour
)

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// idTokenClockSkew is the tolerance, in seconds, applied to the id_token's
// time claims to absorb clock drift between this host and the provider.
const idTokenClockSkew = 60

type oidcTxState struct {
	State        string `json:"s"`
	Nonce        string `json:"n"`
	CodeVerifier string `json:"v"`
	ExpiresUnix  int64  `json:"e"`
}

type oidcTokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
}

type oidcIDTokenClaims struct {
	Issuer          string   `json:"iss"`
	Audience        any      `json:"aud"`
	ExpiresUnix     int64    `json:"exp"`
	IssuedAt        *float64 `json:"iat"`
	NotBefore       *float64 `json:"nbf"`
	AuthorizedParty string   `json:"azp"`
	Nonce           string   `json:"nonce"`
	Subject         string   `json:"sub"`
	Email           string   `json:"email"`
	EmailVerified   any      `json:"email_verified"`
	Groups          []string `json:"groups"`
}

type oidcUserInfo struct {
	Subject       string   `json:"sub"`
	Email         string   `json:"email"`
	EmailVerified any      `json:"email_verified"`
	Groups        []string `json:"groups"`
}

// OIDCProvider implements OpenID Connect Authorization Code + PKCE for Google, Okta, and generic OIDC.
type OIDCProvider struct {
	cfg        OIDCConfig
	auth       *Manager
	httpClient *http.Client

	allowedEmails  map[string]struct{}
	allowedDomains map[string]struct{}
	allowedGroups  map[string]struct{}

	discMu      sync.Mutex
	disc        *oidcDiscovery
	discFetched time.Time

	jwkMu      sync.Mutex
	jwkKeys    []verifyKey
	jwkFetched time.Time
}

// NewOIDCProvider validates OIDC configuration and creates an OIDCProvider.
func NewOIDCProvider(cfg OIDCConfig, auth *Manager) (*OIDCProvider, error) {
	normalizeOIDCConfig(&cfg)

	if cfg.IssuerURL == "" {
		return nil, errors.New("auth.oidc.issuer_url is required when OIDC is enabled")
	}
	if cfg.ClientID == "" {
		return nil, errors.New("auth.oidc.client_id is required when OIDC is enabled")
	}
	if cfg.ClientSecret == "" {
		return nil, errors.New("auth.oidc.client_secret is required when OIDC is enabled")
	}
	if cfg.RedirectURL == "" {
		return nil, errors.New("auth.oidc.redirect_url is required when OIDC is enabled")
	}
	if err := validateHTTPSOrLocalURL("auth.oidc.issuer_url", cfg.IssuerURL); err != nil {
		return nil, err
	}
	if err := validateHTTPSOrLocalURL("auth.oidc.redirect_url", cfg.RedirectURL); err != nil {
		return nil, err
	}
	if len(cfg.AllowedEmails) == 0 && len(cfg.AllowedDomains) == 0 && len(cfg.AllowedGroups) == 0 {
		return nil, errors.New("auth.oidc requires at least one entry in allowed_emails, allowed_domains, or allowed_groups")
	}

	emails := make(map[string]struct{}, len(cfg.AllowedEmails))
	for _, e := range cfg.AllowedEmails {
		if v := strings.ToLower(strings.TrimSpace(e)); v != "" {
			emails[v] = struct{}{}
		}
	}
	domains := make(map[string]struct{}, len(cfg.AllowedDomains))
	for _, d := range cfg.AllowedDomains {
		if v := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@")); v != "" {
			domains[v] = struct{}{}
		}
	}
	groups := make(map[string]struct{}, len(cfg.AllowedGroups))
	for _, g := range cfg.AllowedGroups {
		if v := strings.TrimSpace(g); v != "" {
			groups[v] = struct{}{}
		}
	}

	if len(emails) == 0 && len(domains) == 0 && len(groups) == 0 {
		return nil, errors.New("auth.oidc allowlists contain no non-empty entries")
	}

	return &OIDCProvider{
		cfg:            cfg,
		auth:           auth,
		httpClient:     &http.Client{Timeout: 10 * time.Second},
		allowedEmails:  emails,
		allowedDomains: domains,
		allowedGroups:  groups,
	}, nil
}

func validateHTTPSOrLocalURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("%s must be a valid URL, got %q", field, raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	host := u.Hostname()
	if u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1") {
		return nil
	}
	return fmt.Errorf("%s must use https:// (got %q)", field, raw)
}

func (o *OIDCProvider) getDiscovery(ctx context.Context) (*oidcDiscovery, error) {
	o.discMu.Lock()
	defer o.discMu.Unlock()

	if o.disc != nil && time.Since(o.discFetched) < oidcCacheTTL {
		return o.disc, nil
	}

	discURL := o.cfg.IssuerURL + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := o.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch oidc discovery: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc discovery returned HTTP %d", resp.StatusCode)
	}

	var disc oidcDiscovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&disc); err != nil {
		return nil, fmt.Errorf("decode oidc discovery: %w", err)
	}
	if strings.TrimRight(disc.Issuer, "/") != o.cfg.IssuerURL {
		return nil, fmt.Errorf("oidc discovery issuer mismatch: got %q, want %q", disc.Issuer, o.cfg.IssuerURL)
	}
	if disc.AuthorizationEndpoint == "" || disc.TokenEndpoint == "" || disc.UserinfoEndpoint == "" {
		return nil, errors.New("oidc discovery missing required endpoints")
	}
	if disc.JWKSURI == "" {
		return nil, errors.New("oidc discovery missing jwks_uri")
	}
	if err := validateHTTPSOrLocalURL("oidc.authorization_endpoint", disc.AuthorizationEndpoint); err != nil {
		return nil, err
	}
	if err := validateHTTPSOrLocalURL("oidc.token_endpoint", disc.TokenEndpoint); err != nil {
		return nil, err
	}
	if err := validateHTTPSOrLocalURL("oidc.userinfo_endpoint", disc.UserinfoEndpoint); err != nil {
		return nil, err
	}
	if err := validateHTTPSOrLocalURL("oidc.jwks_uri", disc.JWKSURI); err != nil {
		return nil, err
	}

	o.disc = &disc
	o.discFetched = time.Now()
	return o.disc, nil
}

func randomURLToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// HandleLogin starts the OIDC Authorization Code + PKCE flow.
func (o *OIDCProvider) HandleLogin(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	disc, err := o.getDiscovery(r.Context())
	if err != nil {
		log.Printf("[WARN] OIDC discovery failed: %v", err)
		redirectLoginError(w, r, "sso_unavailable")
		return
	}

	state, err := randomURLToken(32)
	if err != nil {
		redirectLoginError(w, r, "sso_error")
		return
	}
	nonce, err := randomURLToken(32)
	if err != nil {
		redirectLoginError(w, r, "sso_error")
		return
	}
	verifier, err := randomURLToken(32)
	if err != nil {
		redirectLoginError(w, r, "sso_error")
		return
	}

	tx := oidcTxState{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		ExpiresUnix:  o.auth.now().Add(oidcTxTTL).Unix(),
	}
	txJSON, err := json.Marshal(tx)
	if err != nil {
		redirectLoginError(w, r, "sso_error")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     oidcTxCookieName,
		Value:    o.auth.signBlob(purposeOIDCTx, txJSON),
		Path:     "/auth/oidc/",
		MaxAge:   int(oidcTxTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   o.auth.secureCookie || r.TLS != nil,
	})

	authURL, err := url.Parse(disc.AuthorizationEndpoint)
	if err != nil {
		redirectLoginError(w, r, "sso_unavailable")
		return
	}
	q := authURL.Query()
	q.Set("client_id", o.cfg.ClientID)
	q.Set("redirect_uri", o.cfg.RedirectURL)
	q.Set("response_type", "code")
	q.Set("scope", strings.Join(o.cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", pkceS256(verifier))
	q.Set("code_challenge_method", "S256")
	authURL.RawQuery = q.Encode()

	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

// HandleCallback validates state/nonce/PKCE, fetches userinfo, enforces allowlists, and mints a session.
func (o *OIDCProvider) HandleCallback(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Always clear the one-time transaction cookie.
	http.SetCookie(w, &http.Cookie{
		Name:     oidcTxCookieName,
		Value:    "",
		Path:     "/auth/oidc/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   o.auth.secureCookie || r.TLS != nil,
	})

	if providerErr := r.URL.Query().Get("error"); providerErr != "" {
		log.Printf("[WARN] OIDC provider returned error: %s (%s)", providerErr, r.URL.Query().Get("error_description"))
		redirectLoginError(w, r, "sso_denied")
		return
	}

	txCookie, err := r.Cookie(oidcTxCookieName)
	if err != nil {
		redirectLoginError(w, r, "sso_state")
		return
	}
	txRaw, ok := o.auth.verifyBlob(purposeOIDCTx, txCookie.Value)
	if !ok {
		redirectLoginError(w, r, "sso_state")
		return
	}

	var tx oidcTxState
	if err := json.Unmarshal(txRaw, &tx); err != nil || o.auth.now().Unix() > tx.ExpiresUnix {
		redirectLoginError(w, r, "sso_state")
		return
	}

	gotState := r.URL.Query().Get("state")
	if subtle.ConstantTimeCompare([]byte(gotState), []byte(tx.State)) != 1 {
		redirectLoginError(w, r, "sso_state")
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		redirectLoginError(w, r, "sso_error")
		return
	}

	disc, err := o.getDiscovery(r.Context())
	if err != nil {
		log.Printf("[WARN] OIDC discovery failed on callback: %v", err)
		redirectLoginError(w, r, "sso_unavailable")
		return
	}

	tok, err := o.exchangeCode(r.Context(), disc.TokenEndpoint, code, tx.CodeVerifier)
	if err != nil {
		log.Printf("[WARN] OIDC code exchange failed: %v", err)
		redirectLoginError(w, r, "sso_error")
		return
	}

	if err := o.verifyIDTokenSignature(r.Context(), tok.IDToken, disc); err != nil {
		log.Printf("[WARN] OIDC id_token signature verification failed: %v", err)
		redirectLoginError(w, r, "sso_error")
		return
	}

	claims, err := o.validateIDTokenClaims(tok.IDToken, tx.Nonce)
	if err != nil {
		log.Printf("[WARN] OIDC id_token validation failed: %v", err)
		redirectLoginError(w, r, "sso_error")
		return
	}

	info, err := o.fetchUserInfo(r.Context(), disc.UserinfoEndpoint, tok.AccessToken)
	if err != nil {
		log.Printf("[WARN] OIDC userinfo fetch failed: %v", err)
		redirectLoginError(w, r, "sso_error")
		return
	}

	// OIDC Core 5.3.2: the userinfo "sub" MUST exactly match the id_token
	// "sub", otherwise the userinfo claims must not be used. A missing value
	// is a mismatch, not a pass.
	if info.Subject != claims.Subject {
		log.Printf("[WARN] OIDC subject mismatch between id_token (%q) and userinfo (%q)", claims.Subject, info.Subject)
		redirectLoginError(w, r, "sso_error")
		return
	}

	// Take email and email_verified from the same document so a verified flag
	// issued for one address can never vouch for a different one.
	email, verifiedClaim := strings.TrimSpace(info.Email), info.EmailVerified
	if email == "" {
		email, verifiedClaim = strings.TrimSpace(claims.Email), claims.EmailVerified
	} else if verifiedClaim == nil && strings.EqualFold(email, strings.TrimSpace(claims.Email)) {
		verifiedClaim = claims.EmailVerified
	}
	verified := parseBoolClaim(verifiedClaim)
	groups := info.Groups
	if len(groups) == 0 {
		groups = claims.Groups
	}

	if !o.isAuthorized(email, verified, groups) {
		log.Printf("[WARN] OIDC user %q (verified=%v, sub=%q) denied by allowlist", email, verified, info.Subject)
		redirectLoginError(w, r, "sso_unauthorized")
		return
	}

	identity := email
	if identity == "" {
		identity = claims.Subject
	}
	o.auth.setSessionCookieForUser(w, r, identity)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (o *OIDCProvider) exchangeCode(ctx context.Context, tokenEndpoint, code, verifier string) (*oidcTokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", o.cfg.RedirectURL)
	form.Set("client_id", o.cfg.ClientID)
	form.Set("client_secret", o.cfg.ClientSecret)
	form.Set("code_verifier", verifier)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := o.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token endpoint returned HTTP %d", resp.StatusCode)
	}

	var tok oidcTokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return nil, err
	}
	if tok.AccessToken == "" {
		return nil, errors.New("token response missing access_token")
	}
	if tok.IDToken == "" {
		return nil, errors.New("token response missing id_token")
	}
	return &tok, nil
}

func (o *OIDCProvider) validateIDTokenClaims(idToken, expectedNonce string) (*oidcIDTokenClaims, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed id_token JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode id_token payload: %w", err)
	}

	var claims oidcIDTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("parse id_token claims: %w", err)
	}

	if strings.TrimRight(claims.Issuer, "/") != o.cfg.IssuerURL {
		return nil, fmt.Errorf("id_token issuer mismatch: %q", claims.Issuer)
	}
	if !audienceContains(claims.Audience, o.cfg.ClientID) {
		return nil, errors.New("id_token audience mismatch")
	}
	// OIDC Core 3.1.3.7: a token issued for several audiences must name the
	// party it was issued to, and that party must be this client.
	if claims.AuthorizedParty != "" && claims.AuthorizedParty != o.cfg.ClientID {
		return nil, fmt.Errorf("id_token azp mismatch: %q", claims.AuthorizedParty)
	}
	if claims.AuthorizedParty == "" && audienceCount(claims.Audience) > 1 {
		return nil, errors.New("id_token has multiple audiences but no azp")
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return nil, errors.New("id_token nonce mismatch")
	}
	if claims.ExpiresUnix <= 0 {
		return nil, errors.New("id_token missing exp")
	}
	now := o.auth.now().Unix()
	if now > claims.ExpiresUnix+idTokenClockSkew {
		return nil, errors.New("id_token expired")
	}
	if claims.IssuedAt == nil {
		return nil, errors.New("id_token missing iat")
	}
	if int64(*claims.IssuedAt) > now+idTokenClockSkew {
		return nil, errors.New("id_token issued in the future")
	}
	if claims.NotBefore != nil && int64(*claims.NotBefore) > now+idTokenClockSkew {
		return nil, errors.New("id_token not yet valid")
	}
	if claims.Subject == "" {
		return nil, errors.New("id_token missing sub")
	}
	return &claims, nil
}

func (o *OIDCProvider) fetchUserInfo(ctx context.Context, userinfoEndpoint, accessToken string) (*oidcUserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userinfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := o.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo endpoint returned HTTP %d", resp.StatusCode)
	}

	var info oidcUserInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return nil, err
	}
	return &info, nil
}

func (o *OIDCProvider) isAuthorized(email string, emailVerified bool, groups []string) bool {
	emailLower := strings.ToLower(strings.TrimSpace(email))

	if len(o.allowedEmails) > 0 && emailVerified && emailLower != "" {
		if _, ok := o.allowedEmails[emailLower]; ok {
			return true
		}
	}

	if len(o.allowedDomains) > 0 && emailVerified {
		if at := strings.LastIndexByte(emailLower, '@'); at > 0 && at+1 < len(emailLower) {
			domain := emailLower[at+1:]
			if _, ok := o.allowedDomains[domain]; ok {
				return true
			}
		}
	}

	if len(o.allowedGroups) > 0 {
		for _, g := range groups {
			if _, ok := o.allowedGroups[g]; ok {
				return true
			}
		}
	}

	return false
}

func audienceContains(aud any, clientID string) bool {
	switch v := aud.(type) {
	case string:
		return v == clientID
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == clientID {
				return true
			}
		}
	}
	return false
}

// audienceCount returns how many audiences the aud claim names.
func audienceCount(aud any) int {
	switch v := aud.(type) {
	case string:
		return 1
	case []any:
		return len(v)
	}
	return 0
}

func parseBoolClaim(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return strings.EqualFold(b, "true")
	}
	return false
}

func redirectLoginError(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/login?error="+url.QueryEscape(code), http.StatusFound)
}

// normalizeOIDCConfig fills provider-specific defaults.
func normalizeOIDCConfig(c *OIDCConfig) {
	c.Provider = strings.ToLower(strings.TrimSpace(c.Provider))
	if c.Provider == "" && strings.Contains(strings.ToLower(c.IssuerURL), "accounts.google.com") {
		c.Provider = "google"
	} else if c.Provider == "" && strings.Contains(strings.ToLower(c.IssuerURL), "okta.") {
		c.Provider = "okta"
	} else if c.Provider == "" {
		c.Provider = "oidc"
	}

	if c.Provider == "google" && c.IssuerURL == "" {
		c.IssuerURL = "https://accounts.google.com"
	}
	c.IssuerURL = strings.TrimRight(strings.TrimSpace(c.IssuerURL), "/")

	if c.DisplayName == "" {
		switch c.Provider {
		case "google":
			c.DisplayName = "Google"
		case "okta":
			c.DisplayName = "Okta"
		default:
			c.DisplayName = "SSO"
		}
	}
	if len(c.Scopes) == 0 {
		c.Scopes = []string{"openid", "email", "profile"}
	}
}
