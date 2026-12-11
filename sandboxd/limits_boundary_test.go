package sandboxd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLimitsBoundaries(t *testing.T) {
	tests := []struct {
		name     string
		set      func(*Limits, float64)
		max, min float64
		get      func(Limits) float64
	}{
		{"memory", func(l *Limits, v float64) { l.MemoryMB = int(v) }, 8192, 1, func(l Limits) float64 { return float64(l.MemoryMB) }},
		{"cpu", func(l *Limits, v float64) { l.CPUs = v }, 4, 0.01, func(l Limits) float64 { return l.CPUs }},
		{"pids", func(l *Limits, v float64) { l.Pids = int(v) }, 4096, 1, func(l Limits) float64 { return float64(l.Pids) }},
		{"tmp", func(l *Limits, v float64) { l.TmpMB = int(v) }, 4096, 1, func(l Limits) float64 { return float64(l.TmpMB) }},
		{"seconds", func(l *Limits, v float64) { l.MaxSeconds = int(v) }, 21600, 1, func(l Limits) float64 { return float64(l.MaxSeconds) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, c := range []struct {
				name     string
				value    float64
				fallback bool
			}{{"negative", -1, true}, {"zero", 0, true}, {"minimum", tt.min, false}, {"maximum", tt.max, false}, {"above", tt.max + 1, true}} {
				t.Run(c.name, func(t *testing.T) {
					l := DefaultLimits
					tt.set(&l, c.value)
					got := l.withDefaults()
					want := c.value
					if c.fallback {
						want = tt.get(DefaultLimits)
					}
					if tt.get(got) != want {
						t.Fatalf("got %v want %v", tt.get(got), want)
					}
					tt.set(&l, want)
					if got != l {
						t.Fatalf("other fields changed: got %+v want %+v", got, l)
					}
				})
			}
		})
	}
}

func TestImageAllowlistRejectsUnlisted(t *testing.T) {
	s := New(Config{Images: []string{"trusted:latest"}})
	for _, image := range []string{"", "other:latest", "trusted", "Trusted:latest", "trusted:latest-extra"} {
		t.Run(image, func(t *testing.T) {
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(`{"image":"`+image+`"}`)))
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "image_not_allowed") {
				t.Fatalf("got %d %s", w.Code, w.Body.String())
			}
		})
	}
}
