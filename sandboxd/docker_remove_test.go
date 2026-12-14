package sandboxd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDockerRemoveStatus(t *testing.T) {
	for _, volume := range []bool{false, true} {
		for _, status := range []int{204, 404, 409, 500} {
			t.Run(fmt.Sprintf("volume=%t/status=%d", volume, status), func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					path := "/v1.43/containers/item"
					if volume {
						path = "/v1.43/volumes/item"
					}
					if r.Method != "DELETE" || r.URL.Path != path || r.URL.Query().Get("force") != "true" {
						t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
					}
					w.WriteHeader(status)
					if status != 204 {
						fmt.Fprint(w, "404 in response text")
					}
				}))
				defer srv.Close()
				d := &docker{http: &http.Client{Transport: rewriteTransport{base: srv.URL}}}
				var err error
				if volume {
					err = d.removeVolume(context.Background(), "item")
				} else {
					err = d.remove(context.Background(), "item")
				}
				if status == 204 || status == 404 {
					if err != nil {
						t.Fatal(err)
					}
					return
				}
				var response *dockerHTTPError
				if !errors.As(err, &response) || response.status != status {
					t.Fatalf("expected status %d, got %v", status, err)
				}
			})
		}
	}
}

func TestDockerRemoveTransportError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	base := srv.URL
	srv.Close()
	d := &docker{http: &http.Client{Transport: rewriteTransport{base: base}}}
	for _, remove := range []func(context.Context, string) error{d.remove, d.removeVolume} {
		if err := remove(context.Background(), "item"); err == nil || !strings.Contains(err.Error(), "connect") {
			t.Fatalf("expected transport failure, got %v", err)
		}
	}
}
