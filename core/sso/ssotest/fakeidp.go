// Package ssotest is a local fake OpenID Provider for tests: discovery, JWKS
// with key rotation, an authorize endpoint, a PKCE-checking token endpoint and
// userinfo. Keys are generated per instance (self-signed, never shipped).
package ssotest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

// Key is a signing key published in the JWKS.
type Key struct {
	Kid string
	RSA *rsa.PrivateKey
	EC  *ecdsa.PrivateKey
}

// NewRSAKey makes a 2048-bit RSA key.
func NewRSAKey(t testing.TB, kid string) *Key {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &Key{Kid: kid, RSA: k}
}

// NewECKey makes a P-256 key.
func NewECKey(t testing.TB, kid string) *Key {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Key{Kid: kid, EC: k}
}

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (k *Key) jwk() map[string]any {
	if k.RSA != nil {
		return map[string]any{"kty": "RSA", "kid": k.Kid, "use": "sig", "alg": "RS256", "n": enc(k.RSA.N.Bytes()), "e": enc(big.NewInt(int64(k.RSA.E)).Bytes())}
	}
	x, y := make([]byte, 32), make([]byte, 32)
	k.EC.X.FillBytes(x)
	k.EC.Y.FillBytes(y)
	return map[string]any{"kty": "EC", "kid": k.Kid, "use": "sig", "alg": "ES256", "crv": "P-256", "x": enc(x), "y": enc(y)}
}

// Sign produces a compact JWT. alg overrides the header alg when non-empty.
func (k *Key) Sign(t testing.TB, claims map[string]any, alg string) string {
	if alg == "" {
		alg = "RS256"
		if k.EC != nil {
			alg = "ES256"
		}
	}
	h, _ := json.Marshal(map[string]any{"alg": alg, "kid": k.Kid, "typ": "JWT"})
	p, _ := json.Marshal(claims)
	input := enc(h) + "." + enc(p)
	sum := sha256.Sum256([]byte(input))
	var sig []byte
	var err error
	if k.RSA != nil {
		sig, err = rsa.SignPKCS1v15(rand.Reader, k.RSA, crypto.SHA256, sum[:])
	} else {
		var r, s *big.Int
		r, s, err = ecdsa.Sign(rand.Reader, k.EC, sum[:])
		sig = make([]byte, 64)
		if err == nil {
			r.FillBytes(sig[:32])
			s.FillBytes(sig[32:])
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + enc(sig)
}

type pending struct {
	nonce, challenge, redirect string
}

// IdP is the fake provider. Fields may be changed between logins.
type IdP struct {
	*httptest.Server
	ClientID, ClientSecret string

	mu sync.Mutex
	// Published keys and the one used for signing (rotate by changing both).
	Published []*Key
	Signer    *Key
	// Claims for the next ID token (iss/aud/exp/iat/nonce are filled in).
	Claims map[string]any
	// Userinfo claims (sub is filled in); nil disables the endpoint body.
	Userinfo map[string]any
	// Tamper lets a test alter the final claims before signing.
	Tamper  func(map[string]any)
	codes   map[string]pending
	JWKSHit int
}

// New starts a fake IdP on a loopback httptest server.
func New(t testing.TB) *IdP {
	idp := &IdP{ClientID: "warden-test", ClientSecret: "s3cret-value", codes: map[string]pending{}}
	k := NewRSAKey(t, "k1")
	idp.Published, idp.Signer = []*Key{k}, k
	mux := http.NewServeMux()
	idp.Server = httptest.NewServer(mux)
	t.Cleanup(idp.Close)
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize",
			"token_endpoint": idp.URL + "/token", "userinfo_endpoint": idp.URL + "/userinfo", "jwks_uri": idp.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256", "ES256"}, "token_endpoint_auth_methods_supported": []string{"client_secret_basic"}})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		idp.mu.Lock()
		defer idp.mu.Unlock()
		idp.JWKSHit++
		keys := []any{}
		for _, k := range idp.Published {
			keys = append(keys, k.jwk())
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != idp.ClientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" {
			http.Error(w, "bad authorize request", 400)
			return
		}
		code := fmt.Sprintf("code-%d", time.Now().UnixNano())
		idp.mu.Lock()
		idp.codes[code] = pending{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri")}
		idp.mu.Unlock()
		u, _ := url.Parse(q.Get("redirect_uri"))
		rq := u.Query()
		rq.Set("code", code)
		rq.Set("state", q.Get("state"))
		u.RawQuery = rq.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		id, secret, okAuth := r.BasicAuth()
		if !okAuth || id != idp.ClientID || secret != idp.ClientSecret {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
			return
		}
		_ = r.ParseForm()
		idp.mu.Lock()
		p, found := idp.codes[r.Form.Get("code")]
		delete(idp.codes, r.Form.Get("code"))
		idp.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !found || enc(sum[:]) != p.challenge || r.Form.Get("redirect_uri") != p.redirect {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		idp.mu.Lock()
		claims := map[string]any{"iss": idp.URL, "aud": idp.ClientID, "exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": p.nonce}
		for k, v := range idp.Claims {
			claims[k] = v
		}
		if idp.Tamper != nil {
			idp.Tamper(claims)
		}
		signer := idp.Signer
		idp.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": signer.Sign(nil, claims, ""), "access_token": "at-" + r.Form.Get("code"), "token_type": "Bearer"})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		idp.mu.Lock()
		defer idp.mu.Unlock()
		out := map[string]any{"sub": idp.Claims["sub"]}
		for k, v := range idp.Userinfo {
			out[k] = v
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	return idp
}

// Set replaces the next login's claims under the lock.
func (idp *IdP) Set(fn func(*IdP)) {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	fn(idp)
}
