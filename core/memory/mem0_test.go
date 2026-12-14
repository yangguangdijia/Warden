package memory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/internal/testdb"
)

type stubAuthority struct {
	memories []Memory
	err      error
}

func (s *stubAuthority) Recall(context.Context, Scope) ([]Memory, error) { return s.memories, s.err }

func TestMem0OfficialProtocol(t *testing.T) {
	sc := Scope{"project", "one"}
	id := "11111111-1111-4111-8111-111111111111"
	auth := &stubAuthority{memories: []Memory{{ID: id, Scope: sc, Content: "authoritative", ContentHash: hash("authoritative"), Status: "active"}}}
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Error("missing auth")
		}
		switch r.URL.Path {
		case "/search":
			var b struct {
				Query   string            `json:"query"`
				Filters map[string]string `json:"filters"`
				TopK    int               `json:"top_k"`
			}
			if json.NewDecoder(r.Body).Decode(&b) != nil || b.Query != "question" || b.Filters["user_id"] != Mem0Namespace(sc) || b.TopK != 7 {
				t.Errorf("search request: %+v", b)
			}
			fmt.Fprintf(w, `{"results":[{"id":"other","memory":"untrusted","metadata":{"warden_memory_id":%q,"content_sha256":%q}},{"metadata":{"warden_memory_id":%q,"content_sha256":%q}}]}`, id, hash("authoritative"), id, hash("authoritative"))
		case "/memories":
			var b struct {
				UserID   string              `json:"user_id"`
				Infer    *bool               `json:"infer"`
				Metadata map[string]string   `json:"metadata"`
				Messages []map[string]string `json:"messages"`
			}
			if json.NewDecoder(r.Body).Decode(&b) != nil || b.UserID != Mem0Namespace(sc) || b.Infer == nil || *b.Infer || b.Metadata["warden_memory_id"] != id || len(b.Messages) != 1 || b.Messages[0]["content"] != "authoritative" {
				t.Errorf("index request: %+v", b)
			}
			fmt.Fprint(w, `{"results":[{"id":"mem0-id"}]}`)
		case "/memories/mem0-id":
			if r.Method != "DELETE" {
				t.Error(r.Method)
			}
			fmt.Fprint(w, `{"message":"ok"}`)
		default:
			t.Error(r.URL.Path)
		}
	}))
	defer server.Close()
	a, err := NewMem0Adapter(Mem0Config{URL: server.URL, Token: "secret", TopK: 7}, auth)
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.Search(context.Background(), sc, "question")
	if err != nil || len(got) != 1 || got[0].Content != "authoritative" {
		t.Fatal(got, err)
	}
	ids, err := a.Index(context.Background(), auth.memories[0])
	if err != nil || len(ids) != 1 || ids[0] != "mem0-id" {
		t.Fatal(ids, err)
	}
	if err = a.Delete(context.Background(), ids[0]); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 3 {
		t.Fatal(calls)
	}
}

func TestMem0Failures(t *testing.T) {
	sc := Scope{"global", "global"}
	auth := &stubAuthority{}
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"status", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }},
		{"redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/other", 302) }},
		{"malformed", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"results":null}`) }},
		{"oversized", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, strings.Repeat("x", (1<<20)+1)) }},
		{"timeout", func(w http.ResponseWriter, r *http.Request) { time.Sleep(100 * time.Millisecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			a, err := NewMem0Adapter(Mem0Config{URL: srv.URL, Timeout: 20 * time.Millisecond}, auth)
			if err != nil {
				t.Fatal(err)
			}
			got, err := a.Search(context.Background(), sc, "q")
			if got != nil || !errors.Is(err, ErrMem0Degraded) {
				t.Fatal(got, err)
			}
		})
	}
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := closed.URL
	closed.Close()
	adapter, err := NewMem0Adapter(Mem0Config{URL: url}, auth)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := adapter.Search(context.Background(), sc, "q"); got != nil || !errors.Is(err, ErrMem0Degraded) {
		t.Fatalf("closed listener: %v %v", got, err)
	}
	if _, err := NewMem0Adapter(Mem0Config{URL: "http://example.com"}, auth); err == nil {
		t.Fatal("remote not blocked")
	}
	if a, err := NewMem0Adapter(Mem0Config{}, nil); err != nil || a != nil {
		t.Fatal(a, err)
	}
}

func TestMem0IntersectionPG(t *testing.T) {
	p := testdb.Open(t)
	ctx := context.Background()
	s := Service{Pool: p}
	actor := testdb.User(t, p, "mem0-owner", "", nil, charter.Scope{})
	sc := Scope{"project", "mem0"}
	makeMemory := func(key, content string) Memory {
		t.Helper()
		c, e := s.SubmitCandidate(ctx, actor, Candidate{Scope: sc, Key: key, Content: content})
		if e != nil {
			t.Fatal(e)
		}
		m, e := s.ApproveCandidate(ctx, actor, c.ID, Approval{})
		if e != nil {
			t.Fatal(e)
		}
		return m
	}
	a := makeMemory("a", "first")
	b := makeMemory("b", "second")
	stale := makeMemory("stale", "forgotten")
	old := makeMemory("replace", "old")
	replacement := makeMemory("replacement", "replacement")
	pending, err := s.SubmitCandidate(ctx, actor, Candidate{Scope: sc, Key: "pending", Content: "pending"})
	if err != nil {
		t.Fatal(err)
	}
	otherScope := Scope{"project", "other"}
	otherCandidate, err := s.SubmitCandidate(ctx, actor, Candidate{Scope: otherScope, Key: "other", Content: "cross scope"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.ApproveCandidate(ctx, actor, otherCandidate.ID, Approval{})
	if err != nil {
		t.Fatal(err)
	}
	unknown := Memory{ID: "11111111-1111-4111-8111-111111111111", ContentHash: hash("unknown")}
	if err := s.Forget(ctx, actor, stale.ID, "forget"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Exec(ctx, `UPDATE memories SET status='superseded' WHERE id=$1`, old.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Exec(ctx, `UPDATE memories SET expires_at=now()-interval '1 second' WHERE id=$1`, replacement.ID); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"results":[`)
		for i, m := range []Memory{b, stale, old, replacement, {ID: pending.ID, ContentHash: pending.ContentHash}, other, unknown, a} {
			if i > 0 {
				fmt.Fprint(w, ",")
			}
			fmt.Fprintf(w, `{"metadata":{"warden_memory_id":%q,"content_sha256":%q}}`, m.ID, m.ContentHash)
		}
		fmt.Fprint(w, `]}`)
	}))
	defer server.Close()
	adapter, err := NewMem0Adapter(Mem0Config{URL: server.URL}, s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := adapter.Search(ctx, sc, "q")
	if err != nil || len(got) != 2 || got[0].ID != b.ID || got[1].ID != a.ID {
		t.Fatal(got, err)
	}
	if err = s.Forget(ctx, actor, b.ID, "forget"); err != nil {
		t.Fatal(err)
	}
	got, err = adapter.Search(ctx, sc, "q")
	if err != nil || len(got) != 1 || got[0].ID != a.ID {
		t.Fatal(got, err)
	}
}

// A misbehaving authority that returns rows from another team's scope must not
// widen what Mem0 recall returns: results are re-checked against the requested scope.
func TestMem0SearchDropsForeignScopeFromAuthority(t *testing.T) {
	want := Scope{"project", "sre"}
	foreign := Memory{ID: "22222222-2222-4222-8222-222222222222", Scope: Scope{"project", "other"}, Content: "other team secret", ContentHash: hash("other team secret"), Status: "active"}
	own := Memory{ID: "33333333-3333-4333-8333-333333333333", Scope: want, Content: "team note", ContentHash: hash("team note"), Status: "active"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"results":[{"metadata":{"warden_memory_id":%q,"content_sha256":%q}},{"metadata":{"warden_memory_id":%q,"content_sha256":%q}}]}`, foreign.ID, foreign.ContentHash, own.ID, own.ContentHash)
	}))
	defer server.Close()
	a, err := NewMem0Adapter(Mem0Config{URL: server.URL}, &stubAuthority{memories: []Memory{foreign, own}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.Search(context.Background(), want, "q")
	if err != nil || len(got) != 1 || got[0].ID != own.ID {
		t.Fatalf("foreign scope leaked: %+v %v", got, err)
	}
}
