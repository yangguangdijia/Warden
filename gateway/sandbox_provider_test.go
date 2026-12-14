package gateway

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/sandbox"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type fakeSandboxProvider struct {
	archive string
	fail    error
}

func (f *fakeSandboxProvider) Claim(context.Context, sandbox.ClaimRequest) (sandbox.ClaimResult, error) {
	return sandbox.ClaimResult{ID: "fake"}, f.fail
}
func (f *fakeSandboxProvider) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResult, error) {
	return sandbox.ExecResult{}, f.fail
}
func (f *fakeSandboxProvider) Archive(_ context.Context, id, dir string, r io.Reader) error {
	if id != "fake" || dir != "repo" {
		return errors.New("wrong archive target")
	}
	b, err := io.ReadAll(r)
	f.archive = string(b)
	if err != nil {
		return err
	}
	return f.fail
}
func (f *fakeSandboxProvider) Finish(context.Context, string) (sandbox.FinishResult, error) {
	return sandbox.FinishResult{}, f.fail
}
func (f *fakeSandboxProvider) Pause(context.Context, string) error  { return f.fail }
func (f *fakeSandboxProvider) Resume(context.Context, string) error { return f.fail }
func (f *fakeSandboxProvider) List(context.Context) (map[string]any, error) {
	return map[string]any{"sandboxes": []string{"fake"}}, f.fail
}
func (f *fakeSandboxProvider) Reconcile(context.Context) error { return f.fail }

func TestGatewayUsesSandboxProvider(t *testing.T) {
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/git/archive" || r.Header.Get("Authorization") != "Bearer broker-token" {
			t.Error("unexpected broker request")
		}
		io.WriteString(w, "archive")
	}))
	defer broker.Close()
	f := &fakeSandboxProvider{}
	g, err := New(nil, Config{Sandbox: f, Broker: httpx.NewClient(broker.URL, "broker-token", time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	n, err := g.pipeArchive(context.Background(), "lease", "repo", "ref", "fake")
	if err != nil || n != 7 || f.archive != "archive" {
		t.Fatalf("archive: %d %q %v", n, f.archive, err)
	}
	w := httptest.NewRecorder()
	g.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/v1/sandboxes", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "fake") {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	f.fail = errors.New("provider unavailable")
	if _, err = g.pipeArchive(context.Background(), "lease", "repo", "ref", "fake"); err == nil {
		t.Fatal("archive error ignored")
	}
	w = httptest.NewRecorder()
	g.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/v1/sandboxes", nil))
	if w.Code < 400 {
		t.Fatalf("list failure ignored: %d", w.Code)
	}
}
