package sso_test

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/sso"
	"github.com/yangguangdijia/warden/core/sso/ssotest"
)

func claims(idp *ssotest.IdP, nonce string) map[string]any {
	return map[string]any{"iss": idp.URL, "aud": idp.ClientID, "sub": "u-1", "nonce": nonce,
		"exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix()}
}

func TestVerifyIDToken(t *testing.T) {
	idp := ssotest.New(t)
	c := sso.NewClient()
	ctx := context.Background()
	d, err := c.Discover(ctx, idp.URL)
	if err != nil {
		t.Fatal(err)
	}
	good := idp.Signer.Sign(t, claims(idp, "n1"), "")
	if cl, err := c.VerifyIDToken(ctx, d, good, idp.ClientID, "n1"); err != nil || cl.String("sub") != "u-1" {
		t.Fatalf("valid RS256 token refused: %v", err)
	}
	other := ssotest.NewRSAKey(t, "k1") // same kid, different key: forged signature
	cases := map[string]string{
		"forged signature": other.Sign(t, claims(idp, "n1"), ""),
		"alg none":         strings.Join(append(strings.Split(good, ".")[:2], ""), "."),
		"nonce mismatch":   idp.Signer.Sign(t, claims(idp, "other"), ""),
	}
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`))
	cases["alg none header"] = none + "." + strings.Split(good, ".")[1] + "."
	hs := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"k1"}`))
	cases["alg HS256"] = hs + "." + strings.Split(good, ".")[1] + "." + strings.Split(good, ".")[2]
	for name, mutate := range map[string]func(map[string]any){
		"wrong issuer":   func(m map[string]any) { m["iss"] = "https://evil.example" },
		"wrong audience": func(m map[string]any) { m["aud"] = "someone-else" },
		"azp mismatch":   func(m map[string]any) { m["aud"] = []string{idp.ClientID, "x"}; m["azp"] = "x" },
		"expired":        func(m map[string]any) { m["exp"] = time.Now().Add(-5 * time.Minute).Unix() },
		"future iat":     func(m map[string]any) { m["iat"] = time.Now().Add(time.Hour).Unix() },
		"missing sub":    func(m map[string]any) { delete(m, "sub") },
	} {
		cl := claims(idp, "n1")
		mutate(cl)
		cases[name] = idp.Signer.Sign(t, cl, "")
	}
	for name, tok := range cases {
		if _, err := c.VerifyIDToken(ctx, d, tok, idp.ClientID, "n1"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := c.VerifyIDToken(ctx, d, good, idp.ClientID, ""); err == nil {
		t.Error("empty expected nonce accepted")
	}
	// Multiple audiences with matching azp are fine.
	multi := claims(idp, "n1")
	multi["aud"], multi["azp"] = []string{idp.ClientID, "x"}, idp.ClientID
	if _, err := c.VerifyIDToken(ctx, d, idp.Signer.Sign(t, multi, ""), idp.ClientID, "n1"); err != nil {
		t.Fatalf("multi-audience with azp: %v", err)
	}
}

func TestKeyRotationAndES256(t *testing.T) {
	idp := ssotest.New(t)
	now := time.Now()
	c := sso.NewClient()
	c.Now = func() time.Time { return now }
	ctx := context.Background()
	d, err := c.Discover(ctx, idp.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyIDToken(ctx, d, idp.Signer.Sign(t, claims(idp, "n"), ""), idp.ClientID, "n"); err != nil {
		t.Fatal(err)
	}
	// Rotate to an ES256 key with a new kid. Within the min-refresh window the
	// unknown kid is refused without hammering the IdP; afterwards it is fetched.
	ec := ssotest.NewECKey(t, "k2")
	idp.Set(func(i *ssotest.IdP) { i.Published, i.Signer = []*ssotest.Key{i.Published[0], ec}, ec })
	tok := ec.Sign(t, claims(idp, "n"), "")
	if _, err := c.VerifyIDToken(ctx, d, tok, idp.ClientID, "n"); err == nil {
		t.Fatal("unknown kid accepted inside refresh window")
	}
	now = now.Add(time.Minute)
	if _, err := c.VerifyIDToken(ctx, d, tok, idp.ClientID, "n"); err != nil {
		t.Fatalf("rotated ES256 key refused: %v", err)
	}
	// ES256 key used with an RS256 header is refused.
	if _, err := c.VerifyIDToken(ctx, d, ec.Sign(t, claims(idp, "n"), "RS256"), idp.ClientID, "n"); err == nil {
		t.Fatal("alg/key mismatch accepted")
	}
	if idp.JWKSHit != 2 {
		t.Fatalf("JWKS fetched %d times, want 2 (cache + one rotation refresh)", idp.JWKSHit)
	}
}

func TestDiscoveryAndEndpoints(t *testing.T) {
	idp := ssotest.New(t)
	c := sso.NewClient()
	if _, err := c.Discover(context.Background(), idp.URL+"/"); err == nil {
		t.Fatal("issuer mismatch accepted")
	}
	for _, bad := range []string{"http://idp.example.com", "ftp://x", "https://u:p@idp.example.com", "not a url"} {
		if sso.ValidEndpoint(bad) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	for _, good := range []string{"https://idp.example.com/realms/a", "http://127.0.0.1:8080", "http://localhost"} {
		if err := sso.ValidEndpoint(good); err != nil {
			t.Errorf("%s refused: %v", good, err)
		}
	}
	for in, want := range map[string]string{"/#/console": "/#/console", "//evil.com": "/", "https://evil.com": "/", "/\\evil": "/", "": "/"} {
		if got := sso.SafeNext(in); got != want {
			t.Errorf("SafeNext(%q)=%q", in, got)
		}
	}
}
