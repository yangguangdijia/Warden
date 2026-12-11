package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func TestTraceTimelineAccess(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct {
		name   string
		user   *bots.User
		query  string
		status int
	}{
		{"unauthorized", &bots.User{}, "?trace_id=test", http.StatusForbidden},
		{"missing trace", &bots.User{Roles: []string{"auditor"}}, "", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/traces"+tc.query, nil)
			err := s.traceTimeline(httptest.NewRecorder(), r, tc.user)
			e, ok := err.(*httpx.Error)
			if !ok || e.Status != tc.status {
				t.Fatalf("error = %v", err)
			}
		})
	}
}
