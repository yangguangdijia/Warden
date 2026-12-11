package sandboxd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/yangguangdijia/warden/internal/httpx"
)

func TestCleanupFailsClosedWithoutDatabase(t *testing.T) {
	var deletes atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"Id":"orphan","Created":1,"Labels":{"io.warden.sandbox":"1","io.warden.sandbox_id":"sbx-old"}}]`))
	}))
	defer ts.Close()
	s := New(Config{})
	s.docker.http = &http.Client{Transport: rewriteTransport{base: ts.URL}}
	if err := s.Reconcile(context.Background()); err == nil {
		t.Fatal("expected database failure")
	}
	if deletes.Load() != 0 {
		t.Fatal("deleted container without database")
	}
}

type rewriteTransport struct{ base string }

func (t rewriteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.URL.Scheme = "http"
	r2.URL.Host = t.base[len("http://"):]
	return http.DefaultTransport.RoundTrip(r2)
}

func TestProviderReconcileReachesDaemon(t *testing.T) {
	var requests atomic.Int32
	docker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer docker.Close()
	s := New(Config{})
	s.docker.http = &http.Client{Transport: rewriteTransport{base: docker.URL}}
	daemon := httptest.NewServer(httpx.RequireToken("secret", s.Handler()))
	defer daemon.Close()
	p := NewProvider(httpx.NewClient(daemon.URL, "secret", 0))
	if err := p.Reconcile(context.Background()); err == nil || requests.Load() != 0 {
		t.Fatalf("expected database failure from daemon: err=%v docker requests=%d", err, requests.Load())
	}
}

func TestReconcileEndpointRequiresTokenAndReportsFailure(t *testing.T) {
	var requests atomic.Int32
	docker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer docker.Close()
	s := New(Config{})
	s.docker.http = &http.Client{Transport: rewriteTransport{base: docker.URL}}
	handler := httpx.RequireToken("secret", s.Handler())
	request := httptest.NewRequest(http.MethodPost, "/v1/reconcile", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || requests.Load() != 0 {
		t.Fatalf("unauthenticated: status=%d docker requests=%d", response.Code, requests.Load())
	}
	request = httptest.NewRequest(http.MethodPost, "/v1/reconcile", nil)
	request.Header.Set("Authorization", "Bearer secret")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code < 500 || requests.Load() != 0 {
		t.Fatalf("database failure: status=%d docker requests=%d", response.Code, requests.Load())
	}
}
