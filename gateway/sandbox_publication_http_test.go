package gateway

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/sandboxd"
)

func TestPublicationHTTPErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		body, want string
	}{
		{"rejected", 400, `{"error":{"code":"image_not_allowed","message":"denied"}}`, "failed"},
		{"server error", 500, `{"error":{"code":"internal","message":"unknown"}}`, "claiming"},
		{"unclassified client error", 409, `{"error":{"code":"conflict","message":"unknown"}}`, "claiming"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tc.status); fmt.Fprint(w, tc.body) }))
			defer server.Close()
			p := sandboxd.NewProvider(httpx.NewClient(server.URL, "", time.Second))
			d := &publicationDB{}
			_, err := publishSandbox(context.Background(), d, p, &taskCtx{ID: "task", BotID: "bot", Image: "img"})
			if err == nil || d.status != tc.want {
				t.Fatalf("error %v, status %s; want %s", err, d.status, tc.want)
			}
		})
	}
}
