package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func TestPurgeSandboxGuards(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct {
		name, body string
		roles      []string
		status     int
		code       string
	}{
		{name: "operator forbidden", body: `{"confirm":true}`, roles: []string{"operator"}, status: http.StatusForbidden, code: "forbidden"},
		{name: "auditor forbidden", body: `{"confirm":true}`, roles: []string{"auditor"}, status: http.StatusForbidden, code: "forbidden"},
		{name: "confirmation required", body: `{"reason":"x"}`, roles: []string{"admin"}, status: http.StatusBadRequest, code: "confirm_required"},
		{name: "security without sandbox service", body: `{"confirm":true}`, roles: []string{"security"}, status: http.StatusServiceUnavailable, code: "sandbox_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/sandboxes/sbx-1/purge", strings.NewReader(tc.body))
			req.SetPathValue("id", "sbx-1")
			err := s.purgeSandbox(httptest.NewRecorder(), req, &bots.User{Username: "u", Roles: tc.roles})
			var he *httpx.Error
			if !errors.As(err, &he) || he.Status != tc.status || he.Code != tc.code {
				t.Fatalf("err=%v", err)
			}
		})
	}
}
