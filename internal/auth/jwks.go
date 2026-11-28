package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"
)

// jwksCacheTTL bounds how long provider signing keys are cached before a
// refetch. Unknown kids are always looked up again immediately, so a rotation
// is picked up without waiting for this.
const jwksCacheTTL = time.Hour

type jwkSet struct {
	Keys []jsonWebKey `json:"keys"`
}

// jsonWebKey is the subset of RFC 7517 fields needed to verify RSA and EC
// signatures from a provider's JWKS document.
type jsonWebKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// verifyKey is one provider signing key, tagged with the kid/alg it may be used
// for.
type verifyKey struct {
	kid   string
	alg   string
	rsa   *rsa.PublicKey
	ecdsa *ecdsa.PublicKey
}

// allowedJWSAlg reports whether alg is an asymmetric signature algorithm we can
// verify. Symmetric ("HS*") and "none" are rejected so a token cannot be
// validated with the client secret or with no signature at all.
func allowedJWSAlg(alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512":
		return true
	}
	return false
}

func hashForAlg(alg string) (crypto.Hash, hash.Hash, error) {
	switch alg {
	case "RS256", "PS256", "ES256":
		return crypto.SHA256, sha256.New(), nil
	case "RS384", "PS384", "ES384":
		return crypto.SHA384, sha512.New384(), nil
	case "RS512", "PS512", "ES512":
		return crypto.SHA512, sha512.New(), nil
	}
	return 0, nil, fmt.Errorf("unsupported JWS algorithm %q", alg)
}

// minRSAKeyBits is the smallest RSA modulus accepted from a JWKS (RFC 7518
// section 3.3 requires 2048 bits or more).
const minRSAKeyBits = 2048

// curveForAlg returns the one curve an ECDSA JWS algorithm may be used with
// (RFC 7518 section 3.4), so a key on a different curve is never accepted.
func curveForAlg(alg string) elliptic.Curve {
	switch alg {
	case "ES256":
		return elliptic.P256()
	case "ES384":
		return elliptic.P384()
	case "ES512":
		return elliptic.P521()
	}
	return nil
}

func curveFor(crv string) elliptic.Curve {
	switch crv {
	case "P-256":
		return elliptic.P256()
	case "P-384":
		return elliptic.P384()
	case "P-521":
		return elliptic.P521()
	}
	return nil
}

func b64BigInt(s string) (*big.Int, error) {
	if s == "" {
		return nil, errors.New("empty integer")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(b), nil
}

func parseJWKSet(set jwkSet) ([]verifyKey, error) {
	var keys []verifyKey
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch k.Kty {
		case "RSA":
			n, err := b64BigInt(k.N)
			if err != nil {
				continue
			}
			e, err := b64BigInt(k.E)
			if err != nil || e.Sign() <= 0 || !e.IsInt64() {
				continue
			}
			if n.BitLen() < minRSAKeyBits {
				continue
			}
			keys = append(keys, verifyKey{
				kid: k.Kid,
				alg: k.Alg,
				rsa: &rsa.PublicKey{N: n, E: int(e.Int64())},
			})
		case "EC":
			curve := curveFor(k.Crv)
			if curve == nil {
				continue
			}
			x, err := b64BigInt(k.X)
			if err != nil {
				continue
			}
			y, err := b64BigInt(k.Y)
			if err != nil || !curve.IsOnCurve(x, y) {
				continue
			}
			keys = append(keys, verifyKey{
				kid:   k.Kid,
				alg:   k.Alg,
				ecdsa: &ecdsa.PublicKey{Curve: curve, X: x, Y: y},
			})
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("JWKS contained no usable signing keys")
	}
	return keys, nil
}

// fetchJWKS returns the provider's signing keys, refreshing the cache when it
// is stale or when force is set.
func (o *OIDCProvider) fetchJWKS(ctx context.Context, disc *oidcDiscovery, force bool) ([]verifyKey, error) {
	o.jwkMu.Lock()
	defer o.jwkMu.Unlock()

	if !force && o.jwkKeys != nil && time.Since(o.jwkFetched) < jwksCacheTTL {
		return o.jwkKeys, nil
	}
	if disc.JWKSURI == "" {
		return nil, errors.New("oidc discovery document has no jwks_uri")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, disc.JWKSURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := o.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks endpoint returned HTTP %d", resp.StatusCode)
	}

	var set jwkSet
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}
	keys, err := parseJWKSet(set)
	if err != nil {
		return nil, err
	}
	o.jwkKeys = keys
	o.jwkFetched = time.Now()
	return keys, nil
}

// candidateKeys returns the signing keys that could have produced a signature
// with the given kid/alg. A kid that is not cached triggers one refetch so a
// rotation does not force operators to restart.
func (o *OIDCProvider) candidateKeys(ctx context.Context, disc *oidcDiscovery, kid, alg string) ([]verifyKey, error) {
	match := func(keys []verifyKey) []verifyKey {
		var out []verifyKey
		for _, k := range keys {
			if kid != "" && k.kid != kid {
				continue
			}
			if k.alg != "" && k.alg != alg {
				continue
			}
			out = append(out, k)
		}
		return out
	}

	keys, err := o.fetchJWKS(ctx, disc, false)
	if err != nil {
		return nil, err
	}
	if cands := match(keys); len(cands) > 0 {
		return cands, nil
	}

	keys, err = o.fetchJWKS(ctx, disc, true)
	if err != nil {
		return nil, err
	}
	if cands := match(keys); len(cands) > 0 {
		return cands, nil
	}
	return nil, fmt.Errorf("no signing key in JWKS for kid %q alg %q", kid, alg)
}

func verifyJWS(alg string, key verifyKey, signingInput, sig []byte) error {
	hashID, h, err := hashForAlg(alg)
	if err != nil {
		return err
	}
	h.Write(signingInput)
	digest := h.Sum(nil)

	switch {
	case strings.HasPrefix(alg, "RS"):
		if key.rsa == nil {
			return errors.New("JWKS key is not an RSA key")
		}
		return rsa.VerifyPKCS1v15(key.rsa, hashID, digest, sig)
	case strings.HasPrefix(alg, "PS"):
		if key.rsa == nil {
			return errors.New("JWKS key is not an RSA key")
		}
		return rsa.VerifyPSS(key.rsa, hashID, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case strings.HasPrefix(alg, "ES"):
		if key.ecdsa == nil {
			return errors.New("JWKS key is not an EC key")
		}
		if key.ecdsa.Curve != curveForAlg(alg) {
			return fmt.Errorf("JWKS key curve does not match %s", alg)
		}
		size := (key.ecdsa.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return fmt.Errorf("ES signature is %d bytes, want %d", len(sig), 2*size)
		}
		r := new(big.Int).SetBytes(sig[:size])
		s := new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(key.ecdsa, digest, r, s) {
			return errors.New("ES signature verification failed")
		}
		return nil
	}
	return fmt.Errorf("unsupported JWS algorithm %q", alg)
}

// verifyIDTokenSignature validates the JWS signature of idToken against the
// provider's published keys. Claims are checked separately.
func (o *OIDCProvider) verifyIDTokenSignature(ctx context.Context, idToken string, disc *oidcDiscovery) error {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return errors.New("malformed id_token JWT")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("decode id_token header: %w", err)
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return fmt.Errorf("parse id_token header: %w", err)
	}
	if !allowedJWSAlg(hdr.Alg) {
		return fmt.Errorf("id_token uses unsupported or unsafe alg %q", hdr.Alg)
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("decode id_token signature: %w", err)
	}

	keys, err := o.candidateKeys(ctx, disc, hdr.Kid, hdr.Alg)
	if err != nil {
		return err
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	for _, key := range keys {
		if err := verifyJWS(hdr.Alg, key, signingInput, sig); err == nil {
			return nil
		}
	}
	return errors.New("id_token signature verification failed")
}
