package sandboxd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sandboxapi "github.com/yangguangdijia/warden/core/sandbox"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func TestProviderProtocol(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Error("missing authorization")
		}
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/sandboxes":
			var req sandboxapi.ClaimRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.TaskID != "task" || req.Image != "img" {
				t.Errorf("create request: %+v %v", req, err)
			}
			io.WriteString(w, `{"id":"sbx-1","limits":{"memoryMB":1024}}`)
		case "POST /v1/sandboxes/sbx-1/exec":
			io.WriteString(w, `{"exitCode":3,"stdout":"out","cast":"recording"}`)
		case "PUT /v1/sandboxes/sbx-1/archive":
			b, _ := io.ReadAll(r.Body)
			if string(b) != "tar" || r.Header.Get("Content-Type") != "application/x-tar" {
				t.Error("archive mismatch")
			}
			io.WriteString(w, `{}`)
		case "DELETE /v1/sandboxes/sbx-1":
			io.WriteString(w, `{"files":["a"]}`)
		case "GET /v1/sandboxes":
			io.WriteString(w, `{"sandboxes":[],"poolTarget":1}`)
		default:
			io.WriteString(w, `{}`)
		}
	}))
	defer srv.Close()
	p := NewProvider(httpx.NewClient(srv.URL, "secret", time.Minute))
	ctx := context.Background()
	created, err := p.Claim(ctx, sandboxapi.ClaimRequest{TaskID: "task", Image: "img"})
	if err != nil || created.ID != "sbx-1" || created.Limits.MemoryMB != 1024 {
		t.Fatalf("create: %+v %v", created, err)
	}
	out, err := p.Exec(ctx, created.ID, sandboxapi.ExecRequest{Command: "echo"})
	if err != nil || out.ExitCode != 3 || out.Cast != "recording" {
		t.Fatalf("exec: %+v %v", out, err)
	}
	if err = p.Archive(ctx, created.ID, "repo", strings.NewReader("tar")); err != nil {
		t.Fatal(err)
	}
	if err = p.Pause(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	if err = p.Resume(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	destroyed, err := p.Finish(ctx, created.ID)
	if err != nil || len(destroyed.Files) != 1 {
		t.Fatalf("destroy: %+v %v", destroyed, err)
	}
	if err = p.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := p.List(ctx)
	if err != nil || list["poolTarget"] != float64(1) {
		t.Fatalf("list: %+v %v", list, err)
	}
	if len(calls) != 8 || calls[2] != "PUT /v1/sandboxes/sbx-1/archive?dir=repo" || calls[6] != "POST /v1/reconcile" {
		t.Fatalf("calls: %v", calls)
	}
}

func TestProviderFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/v1/sandboxes" {
			io.WriteString(w, `{}`)
			return
		}
		http.Error(w, "failure", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	p := NewProvider(httpx.NewClient(srv.URL, "", time.Minute))
	ctx := context.Background()
	if _, err := p.Claim(ctx, sandboxapi.ClaimRequest{}); err == nil {
		t.Fatal("empty ID accepted")
	}
	if err := p.Reconcile(ctx); err == nil {
		t.Fatal("reconcile failure accepted")
	}
	if _, err := p.Finish(ctx, "sbx"); err == nil {
		t.Fatal("destroy failure accepted")
	}
	if err := p.Archive(ctx, "sbx", "repo", strings.NewReader("x")); err == nil {
		t.Fatal("archive failure accepted")
	}
}
