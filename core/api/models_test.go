package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/modelgw"
)

type fakeModelGovernance struct {
	writes    int
	providers []modelgw.Provider
	budget    modelBudget
	stored    []modelgw.Provider
	audits    []fakeProbeAudit
	keep      []bool
}

type fakeProbeAudit struct {
	Actor, Action, Provider string
	Detail                  map[string]any
}

func (f *fakeModelGovernance) AuditProbe(_ context.Context, actor, action, provider string, detail map[string]any) error {
	f.audits = append(f.audits, fakeProbeAudit{actor, action, provider, detail})
	return nil
}

func (*fakeModelGovernance) Config(context.Context) (string, []map[string]any, []modelConfigHistory, error) {
	return "db-1", []map[string]any{{"name": "p", "apiKey": "secret-key", "baseURL": "https://u:secret-key@example.com/?key=secret-key", "hasApiKey": true}}, []modelConfigHistory{{Version: 1}}, nil
}
func (f *fakeModelGovernance) SetConfig(_ context.Context, _ string, providers []modelgw.Provider, keep []bool) (string, error) {
	f.providers = providers
	f.keep = keep
	f.writes++
	return "", errors.New("secret-key")
}
func (f *fakeModelGovernance) StoredProvider(_ context.Context, name string) (modelgw.Provider, bool, error) {
	for _, p := range f.stored {
		if p.Name == name {
			return p, true, nil
		}
	}
	return modelgw.Provider{}, false, nil
}
func (*fakeModelGovernance) Budgets(context.Context) ([]modelBudget, error) { return nil, nil }
func (f *fakeModelGovernance) SetBudget(_ context.Context, _ string, budget modelBudget) error {
	f.budget = budget
	f.writes++
	return nil
}
func TestModelGovernanceAuthorizationAndRedaction(t *testing.T) {
	store := &fakeModelGovernance{}
	mux := http.NewServeMux()
	modelGovernanceRoutes(mux, store)
	call := func(method, path, body string, roles []string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, &bots.User{Username: "alice", Roles: roles}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	for _, p := range []string{"/api/models/config", "/api/models/budgets"} {
		if w := call("GET", p, "", nil); w.Code != 403 {
			t.Fatalf("%s: %d", p, w.Code)
		}
	}
	for _, role := range []string{"security", "auditor"} {
		for _, path := range []string{"/api/models/config", "/api/models/budgets"} {
			if w := call("GET", path, "", []string{role}); w.Code != 200 || strings.Contains(w.Body.String(), "secret-key") {
				t.Fatalf("%s %s: %d %s", role, path, w.Code, w.Body.String())
			}
			writePath := path
			if path == "/api/models/budgets" {
				writePath += "/b"
			}
			if w := call("PUT", writePath, "{}", []string{role}); w.Code != 403 {
				t.Fatalf("%s write %s: %d", role, path, w.Code)
			}
		}
	}
	w := call("GET", "/api/models/config", "", []string{"admin"})
	if w.Code != 200 || strings.Contains(w.Body.String(), "secret-key") || strings.Contains(w.Body.String(), "apiKey") {
		t.Fatalf("redaction: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"history"`) || !strings.Contains(w.Body.String(), `"hasApiKey":true`) {
		t.Fatalf("missing metadata: %s", w.Body.String())
	}
	body := `{"providers":[{"name":"p","baseURL":"https://example.com","model":"m","tier":"small","apiKey":"secret-key"}]}`
	w = call("PUT", "/api/models/config", body, nil)
	if w.Code != 403 || store.writes != 0 {
		t.Fatal("unauthorized mutation")
	}
	w = call("PUT", "/api/models/config", body, []string{"admin"})
	if w.Code != 500 || strings.Contains(w.Body.String(), "secret-key") {
		t.Fatalf("error leaked secret: %s", w.Body.String())
	}
	keep := `{"providers":[{"name":"p","baseURL":"https://example.com","model":"m","tier":"small","keepApiKey":true}]}`
	if w = call("PUT", "/api/models/config", keep, []string{"admin"}); w.Code != 400 || store.writes != 1 || !strings.Contains(w.Body.String(), "key_required") {
		t.Fatalf("keepApiKey without a matching saved provider: %d %s", w.Code, w.Body.String())
	}
	store.stored = []modelgw.Provider{{Name: "p", BaseURL: "https://example.com", Model: "m", Tier: "small", APIKey: "secret-key"}}
	w = call("PUT", "/api/models/config", keep, []string{"admin"})
	if w.Code != 500 || len(store.providers) != 1 || store.providers[0].APIKey != "" {
		t.Fatal("key retention not forwarded")
	}
	w = call("PUT", "/api/models/budgets/b", `{"limitCNY":-1}`, []string{"admin"})
	if w.Code != 400 || store.writes != 2 {
		t.Fatal("invalid budget accepted")
	}
	w = call("PUT", "/api/models/budgets/b", `{"limitCNY":5}`, []string{"admin"})
	if w.Code != 200 || store.budget.BotID != "b" || store.budget.LimitCNY != 5 {
		t.Fatalf("budget write: %d %+v", w.Code, store.budget)
	}
}

type keylessModelGovernance struct{ fakeModelGovernance }

func (f *keylessModelGovernance) SetConfig(context.Context, string, []modelgw.Provider, []bool) (string, error) {
	f.writes++
	return "", modelgw.ErrConfigKeyRequired
}

func TestModelConfigRejectedWithoutEncryptionKey(t *testing.T) {
	store := &keylessModelGovernance{}
	mux := http.NewServeMux()
	modelGovernanceRoutes(mux, store)
	body := `{"providers":[{"name":"p","baseURL":"https://example.com/v1","model":"m","tier":"small","apiKey":"secret-key"}]}`
	r := httptest.NewRequest("PUT", "/api/models/config", strings.NewReader(body))
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, &bots.User{Username: "alice", Roles: []string{"admin"}}))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "model_config_key_required") || strings.Contains(w.Body.String(), "secret-key") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
