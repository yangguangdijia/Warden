// core/metrics/range.go
package metrics

import (
	"net/http"
	"net/url"
	"time"

	"github.com/yangguangdijia/warden/internal/httpx"
)

const MaxRange = 90 * 24 * time.Hour

type Query struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	Bot  string    `json:"bot"`
}

func ParseQuery(v url.Values, now time.Time) (Query, error) {
	to := now.UTC()
	from := to.AddDate(0, 0, -7)
	parse := func(key string) (time.Time, bool, error) {
		s := v.Get(key)
		if s == "" {
			return time.Time{}, false, nil
		}
		for _, layout := range []string{time.RFC3339, "2006-01-02"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC(), true, nil
			}
		}
		return time.Time{}, false, httpx.Errf(http.StatusBadRequest, "bad_range", "%s 不是合法时间（RFC3339 或 YYYY-MM-DD）", key)
	}
	if t, ok, err := parse("from"); err != nil {
		return Query{}, err
	} else if ok {
		from = t
	}
	if t, ok, err := parse("to"); err != nil {
		return Query{}, err
	} else if ok {
		to = t
		if v.Get("from") == "" {
			from = to.AddDate(0, 0, -7)
		}
	}
	if to.After(now.Add(time.Minute)) {
		return Query{}, httpx.Errf(http.StatusBadRequest, "bad_range", "to 不能晚于当前时间")
	}
	if !from.Before(to) || to.Sub(from) > MaxRange {
		return Query{}, httpx.Errf(http.StatusBadRequest, "bad_range", "时间区间需为 from < to 且不超过 90 天")
	}
	return Query{From: from, To: to, Bot: v.Get("bot")}, nil
}
