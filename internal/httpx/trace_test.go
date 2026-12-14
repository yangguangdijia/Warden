package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTraceMiddleware(t *testing.T) {
	cases := []struct {
		name     string
		values   []string
		preserve bool
	}{
		{"valid", []string{"abc-123_X.y"}, true},
		{"missing", nil, false},
		{"invalid", []string{"bad value"}, false},
		{"oversized", []string{strings.Repeat("a", 129)}, false},
		{"multiple", []string{"one", "two"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			h := Trace(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = TraceID(r.Context())
				if r.Header.Get(TraceHeader) != got {
					t.Error("request header differs from context")
				}
				w.WriteHeader(http.StatusUnauthorized)
			}))
			req := httptest.NewRequest("GET", "/", nil)
			for _, v := range tc.values {
				req.Header.Add(TraceHeader, v)
			}
			res := httptest.NewRecorder()
			h.ServeHTTP(res, req)
			if !ValidTraceID(got) || res.Header().Get(TraceHeader) != got {
				t.Fatalf("invalid trace: %q response %q", got, res.Header().Get(TraceHeader))
			}
			if tc.preserve && got != tc.values[0] {
				t.Fatalf("not preserved: %q", got)
			}
			if !tc.preserve && len(got) != 32 {
				t.Fatalf("not generated: %q", got)
			}
		})
	}
}

func TestClientPropagatesTrace(t *testing.T) {
	srv := httptest.NewServer(Trace(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if TraceID(r.Context()) != "trace-123" {
			t.Errorf("received trace %q", TraceID(r.Context()))
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	defer srv.Close()
	c := NewClient(srv.URL, "token", time.Second)
	if err := c.Do(WithTraceID(context.Background(), "trace-123"), "GET", "/", nil, nil); err != nil {
		t.Fatal(err)
	}
	if TraceID(WithTraceID(context.Background(), "bad id")) != "" {
		t.Fatal("accepted invalid context id")
	}
}
