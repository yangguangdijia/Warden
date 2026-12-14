package sandboxd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDockerEngineInfo(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		want       string
		fail       bool
	}{
		{"valid", `{"ID":"engine-123"}`, 200, "engine-123", false},
		{"missing", `{}`, 200, "", true},
		{"blank", `{"ID":"  "}`, 200, "", true},
		{"malformed", "{", 200, "", true},
		{"http error", "failed", 500, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/v1.43/info" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()
			d := &docker{http: &http.Client{Transport: rewriteTransport{base: srv.URL}}}
			got, err := d.engineInfo(context.Background())
			if (err != nil) != tc.fail || got != tc.want {
				t.Fatalf("engineInfo = %q, %v", got, err)
			}
		})
	}
}
