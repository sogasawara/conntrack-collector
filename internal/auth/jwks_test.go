package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// testSigner is a provider signing key for tests: it signs id_tokens and
// publishes the matching public key as a JWK.
type testSigner struct {
	kid string
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
}

func newRSASigner(t *testing.T, kid string) *testSigner {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return &testSigner{kid: kid, rsa: key}
}

func newECSigner(t *testing.T, kid string, curve elliptic.Curve) *testSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}
	return &testSigner{kid: kid, ec: key}
}

func (s *testSigner) jwk() jsonWebKey {
	if s.rsa != nil {
		return jsonWebKey{
			Kty: "RSA", Kid: s.kid, Use: "sig",
			N: b64u(s.rsa.N.Bytes()),
			E: b64u(big.NewInt(int64(s.rsa.E)).Bytes()),
		}
	}
	size := (s.ec.Curve.Params().BitSize + 7) / 8
	return jsonWebKey{
		Kty: "EC", Kid: s.kid, Use: "sig", Crv: s.ec.Curve.Params().Name,
		X: b64u(s.ec.X.FillBytes(make([]byte, size))),
		Y: b64u(s.ec.Y.FillBytes(make([]byte, size))),
	}
}

// sign returns a compact JWS over claims using alg ("RS256", "PS256" or
// "ES256").
func (s *testSigner) sign(t *testing.T, alg string, claims map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": s.kid})
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal jwt claims: %v", err)
	}
	input := b64u(hdr) + "." + b64u(body)
	digest := sha256.Sum256([]byte(input))

	var sig []byte
	switch alg {
	case "RS256":
		sig, err = rsa.SignPKCS1v15(rand.Reader, s.rsa, crypto.SHA256, digest[:])
	case "PS256":
		sig, err = rsa.SignPSS(rand.Reader, s.rsa, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "ES256":
		var r, ss *big.Int
		r, ss, err = ecdsa.Sign(rand.Reader, s.ec, digest[:])
		if err == nil {
			size := (s.ec.Curve.Params().BitSize + 7) / 8
			sig = append(r.FillBytes(make([]byte, size)), ss.FillBytes(make([]byte, size))...)
		}
	default:
		t.Fatalf("testSigner cannot sign %s", alg)
	}
	if err != nil {
		t.Fatalf("sign %s: %v", alg, err)
	}
	return input + "." + b64u(sig)
}

// jwksProvider is an OIDCProvider wired to a test JWKS endpoint. served can be
// swapped to simulate a key rotation; fetches counts JWKS requests.
type jwksProvider struct {
	o       *OIDCProvider
	disc    *oidcDiscovery
	served  atomic.Pointer[[]jsonWebKey]
	fetches atomic.Int32
}

func newJWKSProvider(t *testing.T, keys ...jsonWebKey) *jwksProvider {
	t.Helper()
	p := &jwksProvider{}
	p.served.Store(&keys)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.fetches.Add(1)
		_ = json.NewEncoder(w).Encode(jwkSet{Keys: *p.served.Load()})
	}))
	t.Cleanup(srv.Close)
	p.o = &OIDCProvider{httpClient: srv.Client()}
	p.disc = &oidcDiscovery{JWKSURI: srv.URL}
	return p
}

func (p *jwksProvider) verify(token string) error {
	return p.o.verifyIDTokenSignature(context.Background(), token, p.disc)
}

func TestVerifyIDTokenSignature(t *testing.T) {
	rs := newRSASigner(t, "rsa-1")
	es := newECSigner(t, "ec-1", elliptic.P256())
	p := newJWKSProvider(t, rs.jwk(), es.jwk())
	claims := map[string]any{"sub": "user-123"}

	for _, tc := range []struct {
		alg    string
		signer *testSigner
	}{{"RS256", rs}, {"PS256", rs}, {"ES256", es}} {
		if err := p.verify(tc.signer.sign(t, tc.alg, claims)); err != nil {
			t.Errorf("%s: valid signature rejected: %v", tc.alg, err)
		}
	}

	good := rs.sign(t, "RS256", claims)
	parts := strings.Split(good, ".")

	// The payload is covered by the signature.
	forged := parts[0] + "." + b64u([]byte(`{"sub":"admin"}`)) + "." + parts[2]
	if err := p.verify(forged); err == nil {
		t.Error("token with a modified payload was accepted")
	}

	// A key the provider does not publish cannot sign, even under a known kid.
	if err := p.verify(newRSASigner(t, "rsa-1").sign(t, "RS256", claims)); err == nil {
		t.Error("token signed by an unpublished key was accepted")
	}

	// "none" and symmetric algorithms are never acceptable.
	for _, alg := range []string{"none", "HS256", ""} {
		hdr, _ := json.Marshal(map[string]string{"alg": alg, "kid": "rsa-1"})
		tok := b64u(hdr) + "." + parts[1] + "." + parts[2]
		if alg == "none" {
			tok = b64u(hdr) + "." + parts[1] + "."
		}
		if err := p.verify(tok); err == nil {
			t.Errorf("token with alg %q was accepted", alg)
		}
	}

	// An algorithm must be used with its own key type and curve.
	hdr, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "rsa-1"})
	if err := p.verify(b64u(hdr) + "." + parts[1] + "." + parts[2]); err == nil {
		t.Error("ES256 token naming an RSA key was accepted")
	}
	es384 := newECSigner(t, "ec-384", elliptic.P384())
	p384 := newJWKSProvider(t, es384.jwk())
	if err := p384.verify(es384.sign(t, "ES256", claims)); err == nil {
		t.Error("ES256 token verified against a P-384 key")
	}

	for _, tok := range []string{"", "a.b", "a.b.c.d", "!!.!!.!!"} {
		if err := p.verify(tok); err == nil {
			t.Errorf("malformed token %q was accepted", tok)
		}
	}
}

func TestJWKSCacheAndRotation(t *testing.T) {
	old := newRSASigner(t, "key-old")
	p := newJWKSProvider(t, old.jwk())
	claims := map[string]any{"sub": "user-123"}

	for i := 0; i < 3; i++ {
		if err := p.verify(old.sign(t, "RS256", claims)); err != nil {
			t.Fatalf("verify %d: %v", i, err)
		}
	}
	if got := p.fetches.Load(); got != 1 {
		t.Errorf("JWKS fetched %d times for a cached key, want 1", got)
	}

	// The provider rotates: a kid that is not cached triggers one refetch.
	rotated := newRSASigner(t, "key-new")
	keys := []jsonWebKey{rotated.jwk()}
	p.served.Store(&keys)
	if err := p.verify(rotated.sign(t, "RS256", claims)); err != nil {
		t.Fatalf("token signed with the rotated key was rejected: %v", err)
	}
	if got := p.fetches.Load(); got != 2 {
		t.Errorf("JWKS fetched %d times after rotation, want 2", got)
	}
	// The retired key is gone with the old set.
	if err := p.verify(old.sign(t, "RS256", claims)); err == nil {
		t.Error("token signed with a retired key was accepted")
	}
}

func TestParseJWKSetSkipsUnusableKeys(t *testing.T) {
	good := newRSASigner(t, "good").jwk()

	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	weak := (&testSigner{kid: "weak", rsa: weakKey}).jwk()

	enc := good
	enc.Kid, enc.Use = "enc", "enc"

	offCurve := newECSigner(t, "off-curve", elliptic.P256()).jwk()
	offCurve.Y = b64u(make([]byte, 32))

	keys, err := parseJWKSet(jwkSet{Keys: []jsonWebKey{
		weak, enc, offCurve,
		{Kty: "oct", Kid: "symmetric"},
		{Kty: "EC", Kid: "bad-curve", Crv: "secp256k1"},
		{Kty: "RSA", Kid: "no-modulus", E: "AQAB"},
		good,
	}})
	if err != nil {
		t.Fatalf("parseJWKSet: %v", err)
	}
	if len(keys) != 1 || keys[0].kid != "good" {
		t.Errorf("usable keys = %+v, want only \"good\"", keys)
	}

	if _, err := parseJWKSet(jwkSet{Keys: []jsonWebKey{weak, enc}}); err == nil {
		t.Error("a JWKS with no usable signing key was accepted")
	}
}
