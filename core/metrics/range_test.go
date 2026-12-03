// core/metrics/range_test.go
package metrics_test

import (
	"net/url"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/metrics"
)

func TestParseQuery(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	q, err := metrics.ParseQuery(url.Values{}, now)
	if err != nil || q.To != now || q.From != now.AddDate(0, 0, -7) || q.Bot != "" {
		t.Fatalf("defaults: %+v %v", q, err)
	}
	q, err = metrics.ParseQuery(url.Values{"from": {"2026-11-01"}, "to": {"2026-12-01"}, "bot": {"order-sre"}}, now)
	if err != nil || q.From.Format("2006-01-02") != "2026-11-01" || q.Bot != "order-sre" {
		t.Fatalf("explicit: %+v %v", q, err)
	}
	for name, v := range map[string]url.Values{
		"bad from":  {"from": {"x"}},
		"reversed":  {"from": {"2026-12-02"}, "to": {"2026-12-01"}},
		"too long":  {"from": {"2026-01-01"}, "to": {"2026-12-01"}},
		"future to": {"to": {"2026-12-03T00:00:00Z"}},
	} {
		if _, err := metrics.ParseQuery(v, now); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
