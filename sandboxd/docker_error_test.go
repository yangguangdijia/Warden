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

func TestDockerErrorClassification(t *testing.T) {
	for _, status := range []int{301, 400, 404, 409, 429, 499, 500, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				fmt.Fprint(w, "404 misleading body")
			}))
			defer srv.Close()
			d := &docker{http: &http.Client{Transport: rewriteTransport{base: srv.URL}}}
			err := d.start(context.Background(), "item")
			wrapped := fmt.Errorf("outer: %w", err)
			if err == nil || IsDeterministicDockerError(wrapped) != (status >= 400 && status < 500) || IsDockerNotFound(wrapped) != (status == 404) {
				t.Fatalf("status %d: error=%v deterministic=%t notFound=%t", status, err, IsDeterministicDockerError(wrapped), IsDockerNotFound(wrapped))
			}
		})
	}
	for _, err := range []error{nil, errors.New("docker 404"), context.DeadlineExceeded} {
		if IsDeterministicDockerError(err) || IsDockerNotFound(err) {
			t.Fatalf("misclassified %v", err)
		}
	}
}

func TestDockerArchiveAndExecStatus(t *testing.T) {
	for _, operation := range []string{"archive", "exec"} {
		t.Run(operation, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/exec") {
					fmt.Fprint(w,
						`{"Id":"exec-id"}`)
					return
				}
				w.WriteHeader(http.StatusConflict)
				fmt.Fprint(w, "conflict")
			}))
			defer srv.Close()
			d := &docker{http: &http.Client{Transport: rewriteTransport{base: srv.URL}}}
			var err error
			if operation == "archive" {
				err = d.putArchive(context.Background(), "item", "/workspace", strings.NewReader(""))
			} else {
				_, err = d.exec(context.Background(), "item", []string{"true"}, 1000000000, 1024)
			}
			if !IsDeterministicDockerError(err) || IsDockerNotFound(err) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
