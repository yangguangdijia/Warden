package memory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Mem0Config struct {
	URL         string
	Token       string
	Timeout     time.Duration
	AllowRemote bool
	TopK        int
}

var ErrMem0Degraded = errors.New("mem0 degraded")

type Mem0DegradedError struct{ Reason string }

func (e *Mem0DegradedError) Error() string { return "mem0 degraded: " + e.Reason }
func (e *Mem0DegradedError) Unwrap() error { return ErrMem0Degraded }

type Mem0Adapter struct {
	endpoint  string
	token     string
	client    *http.Client
	authority RecallProvider
	topK      int
}

// NewMem0Adapter returns nil when the sidecar URL is not configured.
func NewMem0Adapter(cfg Mem0Config, authority RecallProvider) (*Mem0Adapter, error) {
	if cfg.URL == "" {
		return nil, nil
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, fmt.Errorf("invalid mem0 URL")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if !cfg.AllowRemote && !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("remote mem0 requires explicit permission")
	}
	if cfg.Timeout < 0 || cfg.TopK < 0 || cfg.TopK > 1000 || strings.ContainsAny(cfg.Token, "\r\n") {
		return nil, fmt.Errorf("invalid mem0 configuration")
	}
	if authority == nil {
		return nil, fmt.Errorf("mem0 requires authoritative recall provider")
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 3 * time.Second
	}
	topK := cfg.TopK
	if topK == 0 {
		topK = 100
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return &Mem0Adapter{endpoint: u.String(), token: cfg.Token, authority: authority, topK: topK, client: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Namespace hashes the scope with unambiguous JSON encoding, preventing cross-scope collisions.
func Mem0Namespace(scope Scope) string {
	b, _ := json.Marshal(scope)
	h := sha256.Sum256(b)
	return "warden-" + hex.EncodeToString(h[:])
}

func (a *Mem0Adapter) request(ctx context.Context, method, path string, payload any) ([]byte, error) {
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, &Mem0DegradedError{Reason: "request"}
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.endpoint+path, body)
	if err != nil {
		return nil, &Mem0DegradedError{Reason: "request"}
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, &Mem0DegradedError{Reason: "unavailable"}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &Mem0DegradedError{Reason: "status"}
	}
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit {
		return nil, &Mem0DegradedError{Reason: "response"}
	}
	return raw, nil
}

// Search uses only ranked Warden identifiers and hashes from Mem0; all returned content comes from the authority.
func (a *Mem0Adapter) Search(ctx context.Context, scope Scope, query string) ([]Memory, error) {
	if !scope.valid() || strings.TrimSpace(query) == "" {
		return nil, ErrInvalid
	}
	raw, err := a.request(ctx, http.MethodPost, "/search", map[string]any{"query": query, "filters": map[string]string{"user_id": Mem0Namespace(scope)}, "top_k": a.topK})
	if err != nil {
		return nil, err
	}
	var wire struct {
		Results *[]struct {
			Metadata struct {
				ID   string `json:"warden_memory_id"`
				Hash string `json:"content_sha256"`
			} `json:"metadata"`
		} `json:"results"`
	}
	if err = json.Unmarshal(raw, &wire); err != nil || wire.Results == nil {
		return nil, &Mem0DegradedError{Reason: "response"}
	}
	authoritative, err := a.authority.Recall(ctx, scope)
	if err != nil {
		return nil, &Mem0DegradedError{Reason: "authority"}
	}
	byID := make(map[string]Memory, len(authoritative))
	for _, m := range authoritative {
		if m.Scope == scope && m.Status == "active" && (m.ExpiresAt == nil || m.ExpiresAt.After(time.Now())) {
			byID[strings.ToLower(m.ID)] = m
		}
	}
	result := make([]Memory, 0, len(*wire.Results))
	for _, r := range *wire.Results {
		id := strings.ToLower(r.Metadata.ID)
		if m, ok := byID[id]; ok && m.ContentHash == r.Metadata.Hash {
			result = append(result, m)
			delete(byID, id)
		}
	}
	return result, nil
}

// Index indexes an already-authorized active record. It returns Mem0 IDs for later best-effort deletion.
// Callers must not make governance writes depend on the outcome.
func (a *Mem0Adapter) Index(ctx context.Context, m Memory) ([]string, error) {
	if !m.Scope.valid() || !uuid(m.ID) {
		return nil, ErrInvalid
	}
	current, err := a.authority.Recall(ctx, m.Scope)
	if err != nil {
		return nil, &Mem0DegradedError{Reason: "authority"}
	}
	var authoritative *Memory
	for i := range current {
		if strings.EqualFold(current[i].ID, m.ID) && current[i].ContentHash == m.ContentHash {
			authoritative = &current[i]
			break
		}
	}
	if authoritative == nil {
		return nil, ErrInvalid
	}
	raw, err := a.request(ctx, http.MethodPost, "/memories", map[string]any{"messages": []map[string]string{{"role": "user", "content": authoritative.Content}}, "user_id": Mem0Namespace(m.Scope), "metadata": map[string]string{"warden_memory_id": authoritative.ID, "content_sha256": authoritative.ContentHash}, "infer": false})
	if err != nil {
		return nil, err
	}
	var response struct {
		Results *[]struct {
			ID string `json:"id"`
		} `json:"results"`
	}
	if json.Unmarshal(raw, &response) != nil || response.Results == nil {
		return nil, &Mem0DegradedError{Reason: "response"}
	}
	ids := make([]string, 0, len(*response.Results))
	for _, r := range *response.Results {
		if r.ID == "" {
			return nil, &Mem0DegradedError{Reason: "response"}
		}
		ids = append(ids, r.ID)
	}
	return ids, nil
}

// Delete removes a known Mem0 ID without changing Warden governance records.
func (a *Mem0Adapter) Delete(ctx context.Context, id string) error {
	if id == "" || strings.ContainsAny(id, "/\\") || id == "." || id == ".." {
		return ErrInvalid
	}
	_, err := a.request(ctx, http.MethodDelete, "/memories/"+url.PathEscape(id), nil)
	return err
}
