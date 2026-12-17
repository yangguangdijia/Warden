// Package sso implements enterprise sign-in over standard OpenID Connect
// (authorization code flow with PKCE) using only the standard library:
// discovery, JWKS fetching with caching and key rotation, RS256/ES256 ID
// token verification, and iss/aud/exp/nonce checks. It also provisions users
// from IdP claims and maps IdP groups to Warden teams and platform roles.
package sso

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Discovery is the subset of the OpenID Provider metadata Warden uses.
type Discovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	TokenAuthMethods      []string `json:"token_endpoint_auth_methods_supported"`
	SigningAlgs           []string `json:"id_token_signing_alg_values_supported"`
}

// Errors surfaced to callers. They are classified so the login page can show a
// specific, non-technical message.
var (
	ErrBadToken   = errors.New("id_token 校验失败")
	ErrUnknownKey = errors.New("找不到签名公钥")
)

const (
	discoveryTTL   = time.Hour
	jwksTTL        = time.Hour
	jwksMinRefresh = 30 * time.Second
	clockSkew      = 60 * time.Second
	maxBody        = 1 << 20
)

// Client talks to OpenID Providers and caches their metadata and keys.
type Client struct {
	HTTP *http.Client
	Now  func() time.Time

	mu   sync.Mutex
	disc map[string]discEntry
	keys map[string]*keySet
}

type discEntry struct {
	d       *Discovery
	fetched time.Time
}

type keySet struct {
	keys    map[string]crypto.PublicKey // kid -> key
	anon    []crypto.PublicKey          // keys without kid
	fetched time.Time
}

// NewClient returns a client with a bounded HTTP timeout that refuses redirects.
func NewClient() *Client {
	return &Client{HTTP: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}}
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// ValidEndpoint requires https, except plain http on a loopback host (local
// testing and same-host IdPs).
func ValidEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("地址无效：%s", raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); u.Scheme == "http" && (host == "localhost" || (ip != nil && ip.IsLoopback())) {
		return nil
	}
	return fmt.Errorf("必须使用 https：%s", raw)
}

func (c *Client) getJSON(ctx context.Context, rawURL, bearer string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s 返回 HTTP %d", redactURL(rawURL), resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(out)
}

func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "?"
	}
	u.RawQuery = ""
	return u.String()
}

// Discover fetches (and caches for an hour) the issuer's metadata. The
// document's issuer must equal the configured issuer exactly.
func (c *Client) Discover(ctx context.Context, issuer string) (*Discovery, error) {
	if err := ValidEndpoint(issuer); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if e, ok := c.disc[issuer]; ok && c.now().Sub(e.fetched) < discoveryTTL {
		c.mu.Unlock()
		return e.d, nil
	}
	c.mu.Unlock()
	d := &Discovery{}
	if err := c.getJSON(ctx, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", "", d); err != nil {
		return nil, fmt.Errorf("读取身份提供方配置失败：%w", err)
	}
	if d.Issuer != issuer {
		return nil, fmt.Errorf("身份提供方声明的 issuer（%s）与配置不一致", d.Issuer)
	}
	for _, ep := range []string{d.AuthorizationEndpoint, d.TokenEndpoint, d.JWKSURI} {
		if err := ValidEndpoint(ep); err != nil {
			return nil, fmt.Errorf("身份提供方配置不完整：%w", err)
		}
	}
	if d.UserinfoEndpoint != "" && ValidEndpoint(d.UserinfoEndpoint) != nil {
		d.UserinfoEndpoint = ""
	}
	c.mu.Lock()
	if c.disc == nil {
		c.disc = map[string]discEntry{}
	}
	c.disc[issuer] = discEntry{d, c.now()}
	c.mu.Unlock()
	return d, nil
}

// Forget drops cached metadata and keys (after a configuration change).
func (c *Client) Forget() {
	c.mu.Lock()
	c.disc, c.keys = nil, nil
	c.mu.Unlock()
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func parseJWK(k jwk) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err1 := b64(k.N)
		e, err2 := b64(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			return nil, errors.New("bad RSA key")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 {
			return nil, errors.New("RSA key too short")
		}
		return pub, nil
	case "EC":
		if k.Crv != "P-256" {
			return nil, errors.New("unsupported curve")
		}
		x, err1 := b64(k.X)
		y, err2 := b64(k.Y)
		if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
			return nil, errors.New("bad EC key")
		}
		// Validate the point via the uncompressed encoding parser.
		raw := append(append([]byte{4}, x...), y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		if err != nil {
			return nil, err
		}
		return pub, nil
	}
	return nil, errors.New("unsupported key type")
}

func (c *Client) fetchKeys(ctx context.Context, jwksURI string) (*keySet, error) {
	var doc struct{ Keys []jwk }
	if err := c.getJSON(ctx, jwksURI, "", &doc); err != nil {
		return nil, fmt.Errorf("读取签名公钥失败：%w", err)
	}
	ks := &keySet{keys: map[string]crypto.PublicKey{}, fetched: c.now()}
	for _, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := parseJWK(k)
		if err != nil {
			continue
		}
		if k.Kid == "" {
			ks.anon = append(ks.anon, pub)
		} else {
			ks.keys[k.Kid] = pub
		}
	}
	return ks, nil
}

// key returns the signing key for kid, refreshing the JWKS when the cache is
// stale or the kid is unknown (key rotation), at most every jwksMinRefresh.
func (c *Client) key(ctx context.Context, jwksURI, kid, alg string) (crypto.PublicKey, error) {
	pick := func(ks *keySet) crypto.PublicKey {
		if ks == nil {
			return nil
		}
		if kid != "" {
			return ks.keys[kid]
		}
		var found crypto.PublicKey
		n := 0
		for _, k := range append(ks.anon, values(ks.keys)...) {
			if keyMatchesAlg(k, alg) {
				found, n = k, n+1
			}
		}
		if n == 1 {
			return found
		}
		return nil
	}
	c.mu.Lock()
	ks := c.keys[jwksURI]
	c.mu.Unlock()
	if ks != nil && c.now().Sub(ks.fetched) < jwksTTL {
		if k := pick(ks); k != nil {
			return k, nil
		}
		if c.now().Sub(ks.fetched) < jwksMinRefresh {
			return nil, ErrUnknownKey
		}
	}
	fresh, err := c.fetchKeys(ctx, jwksURI)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.keys == nil {
		c.keys = map[string]*keySet{}
	}
	c.keys[jwksURI] = fresh
	c.mu.Unlock()
	if k := pick(fresh); k != nil {
		return k, nil
	}
	return nil, ErrUnknownKey
}

func values(m map[string]crypto.PublicKey) []crypto.PublicKey {
	out := make([]crypto.PublicKey, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func keyMatchesAlg(k crypto.PublicKey, alg string) bool {
	switch k.(type) {
	case *rsa.PublicKey:
		return alg == "RS256"
	case *ecdsa.PublicKey:
		return alg == "ES256"
	}
	return false
}

// Claims is a decoded ID token payload.
type Claims map[string]any

// String returns a string claim; dotted names walk nested objects.
func (c Claims) String(name string) string {
	v := c.lookup(name)
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strings.TrimSuffix(fmt.Sprintf("%f", t), ".000000")
	}
	return ""
}

// Strings returns a string-array claim (a single string becomes one element).
func (c Claims) Strings(name string) []string {
	switch t := c.lookup(name).(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []any:
		out := []string{}
		for _, v := range t {
			if s, ok := v.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (c Claims) lookup(name string) any {
	if name == "" {
		return nil
	}
	if v, ok := c[name]; ok {
		return v
	}
	var cur any = map[string]any(c)
	for _, part := range strings.Split(name, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[part]
	}
	return cur
}

func (c Claims) num(name string) (float64, bool) {
	v, ok := c[name].(float64)
	return v, ok
}

// VerifyIDToken checks the signature (RS256 or ES256 only) against the
// issuer's JWKS, then iss, aud/azp, exp, nbf, iat and nonce.
func (c *Client) VerifyIDToken(ctx context.Context, d *Discovery, raw, clientID, nonce string) (Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w：格式错误", ErrBadToken)
	}
	hb, err := b64(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w：头部无效", ErrBadToken)
	}
	var hdr struct{ Alg, Kid, Crit any }
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return nil, fmt.Errorf("%w：头部无效", ErrBadToken)
	}
	alg, _ := hdr.Alg.(string)
	kid, _ := hdr.Kid.(string)
	if hdr.Crit != nil {
		return nil, fmt.Errorf("%w：不支持 crit 头", ErrBadToken)
	}
	if alg != "RS256" && alg != "ES256" {
		return nil, fmt.Errorf("%w：不接受的签名算法 %q", ErrBadToken, alg)
	}
	sig, err := b64(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w：签名无效", ErrBadToken)
	}
	key, err := c.key(ctx, d.JWKSURI, kid, alg)
	if err != nil {
		return nil, fmt.Errorf("%w：%v", ErrBadToken, err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	switch k := key.(type) {
	case *rsa.PublicKey:
		if alg != "RS256" || rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig) != nil {
			return nil, fmt.Errorf("%w：签名不匹配", ErrBadToken)
		}
	case *ecdsa.PublicKey:
		if alg != "ES256" || len(sig) != 64 ||
			!ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return nil, fmt.Errorf("%w：签名不匹配", ErrBadToken)
		}
	default:
		return nil, fmt.Errorf("%w：密钥类型不支持", ErrBadToken)
	}
	pb, err := b64(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w：内容无效", ErrBadToken)
	}
	claims := Claims{}
	if err := json.Unmarshal(pb, &claims); err != nil {
		return nil, fmt.Errorf("%w：内容无效", ErrBadToken)
	}
	if claims.String("iss") != d.Issuer {
		return nil, fmt.Errorf("%w：签发方不匹配", ErrBadToken)
	}
	aud := claims.Strings("aud")
	if !contains(aud, clientID) {
		return nil, fmt.Errorf("%w：受众不匹配", ErrBadToken)
	}
	if azp := claims.String("azp"); (len(aud) > 1 || azp != "") && azp != clientID {
		return nil, fmt.Errorf("%w：授权方不匹配", ErrBadToken)
	}
	now := c.now()
	exp, ok := claims.num("exp")
	if !ok || now.After(time.Unix(int64(exp), 0).Add(clockSkew)) {
		return nil, fmt.Errorf("%w：已过期", ErrBadToken)
	}
	if nbf, ok := claims.num("nbf"); ok && now.Add(clockSkew).Before(time.Unix(int64(nbf), 0)) {
		return nil, fmt.Errorf("%w：尚未生效", ErrBadToken)
	}
	if iat, ok := claims.num("iat"); ok && now.Add(clockSkew).Before(time.Unix(int64(iat), 0)) {
		return nil, fmt.Errorf("%w：签发时间在未来", ErrBadToken)
	}
	if nonce == "" || claims.String("nonce") != nonce {
		return nil, fmt.Errorf("%w：nonce 不匹配", ErrBadToken)
	}
	if claims.String("sub") == "" {
		return nil, fmt.Errorf("%w：缺少 sub", ErrBadToken)
	}
	return claims, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// TokenResponse is the token endpoint's answer.
type TokenResponse struct {
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
}

// Exchange redeems an authorization code with the PKCE verifier. It uses
// client_secret_basic unless the IdP only advertises client_secret_post.
func (c *Client) Exchange(ctx context.Context, d *Discovery, clientID, secret, code, verifier, redirectURI string) (*TokenResponse, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {verifier}}
	usePost := len(d.TokenAuthMethods) > 0 && !contains(d.TokenAuthMethods, "client_secret_basic") && contains(d.TokenAuthMethods, "client_secret_post")
	if usePost || secret == "" {
		form.Set("client_id", clientID)
		if secret != "" {
			form.Set("client_secret", secret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if !usePost && secret != "" {
		req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("换取令牌失败：%w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&e)
		return nil, fmt.Errorf("换取令牌失败：HTTP %d %s", resp.StatusCode, e.Error)
	}
	tr := &TokenResponse{}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(tr); err != nil {
		return nil, fmt.Errorf("换取令牌失败：%w", err)
	}
	if tr.IDToken == "" {
		return nil, errors.New("身份提供方没有返回 id_token（请确认 scope 含 openid）")
	}
	return tr, nil
}

// UserInfo fetches the userinfo endpoint; its sub must equal the ID token's.
func (c *Client) UserInfo(ctx context.Context, d *Discovery, accessToken, sub string) (Claims, error) {
	out := Claims{}
	if err := c.getJSON(ctx, d.UserinfoEndpoint, accessToken, &out); err != nil {
		return nil, fmt.Errorf("读取用户信息失败：%w", err)
	}
	if out.String("sub") != sub {
		return nil, errors.New("用户信息的 sub 与 id_token 不一致")
	}
	return out, nil
}

// PKCEChallenge returns the S256 challenge of a verifier.
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
