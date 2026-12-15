// core/watch/intake.go
package watch

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

type Outcome struct {
	SignalID  string `json:"signalId"`
	Status    string `json:"status"`
	Reason    string `json:"reason,omitempty"`
	TaskID    string `json:"taskId,omitempty"`
	PlanID    string `json:"planId,omitempty"`
	Duplicate bool   `json:"duplicate,omitempty"`
}

type HookResult struct {
	Received int       `json:"received"`
	Outcomes []Outcome `json:"outcomes"`
}

// parsed is one signal from a webhook body.
type parsed struct {
	externalID, fingerprint, severity, title, body string
	labels                                         map[string]string
	resolved                                       bool
}

// Hook authenticates, rate limits, parses and processes one webhook request.
func (s *Service) Hook(ctx context.Context, watchID string, body []byte, token, remote string) (*HookResult, error) {
	if len(body) > MaxBody {
		return nil, httpx.Errf(http.StatusRequestEntityTooLarge, "too_large", "请求体超过 1 MiB")
	}
	var hashed, source string
	err := s.Pool.QueryRow(ctx, `SELECT token_hash, source FROM watches WHERE id::text=$1 AND enabled`, watchID).Scan(&hashed, &source)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if err != nil || subtle.ConstantTimeCompare([]byte(hash(token)), []byte(hashed)) != 1 {
		return nil, unauthorized()
	}
	if !s.allow(watchID) {
		return nil, httpx.Errf(http.StatusTooManyRequests, "rate_limited", "该规则请求过于频繁，请稍后重试")
	}
	list, err := parse(source, body)
	if err != nil {
		return nil, err
	}
	res := &HookResult{Received: len(list), Outcomes: make([]Outcome, 0, len(list))}
	for _, p := range list {
		out, err := s.process(ctx, watchID, hashed, source, p)
		if err != nil {
			return nil, err
		}
		res.Outcomes = append(res.Outcomes, *out)
	}
	return res, nil
}

// allow enforces 60 requests per watch per rolling minute.
func (s *Service) allow(watchID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hits == nil {
		s.hits = map[string][]time.Time{}
	}
	now := s.now()
	cut := now.Add(-time.Minute)
	list := s.hits[watchID]
	kept := list[:0]
	for _, t := range list {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= MaxRequests {
		s.hits[watchID] = kept
		return false
	}
	s.hits[watchID] = append(kept, now)
	return true
}

func parse(source string, body []byte) ([]parsed, error) {
	switch source {
	case "alertmanager":
		var in struct {
			Alerts []struct {
				Fingerprint string            `json:"fingerprint"`
				StartsAt    string            `json:"startsAt"`
				Status      string            `json:"status"`
				Labels      map[string]string `json:"labels"`
				Annotations map[string]string `json:"annotations"`
			} `json:"alerts"`
		}
		if err := json.Unmarshal(body, &in); err != nil {
			return nil, httpx.Errf(http.StatusBadRequest, "bad_signal", "Alertmanager 请求格式错误: %v", err)
		}
		if len(in.Alerts) > MaxSignals {
			return nil, httpx.Errf(http.StatusBadRequest, "too_many_signals", "一次最多 %d 条信号", MaxSignals)
		}
		out := make([]parsed, 0, len(in.Alerts))
		for _, a := range in.Alerts {
			fp := a.Fingerprint
			if fp == "" {
				fp = fingerprint(a.Labels)
			}
			ext := fp + "|" + a.StartsAt
			resolved := strings.EqualFold(a.Status, "resolved")
			if resolved {
				ext += "|resolved"
			}
			title := a.Labels["alertname"]
			if s := a.Annotations["summary"]; s != "" {
				title += " " + s
			}
			text := strings.TrimSpace(a.Annotations["summary"] + "\n" + a.Annotations["description"])
			if a.Labels == nil {
				a.Labels = map[string]string{}
			}
			out = append(out, parsed{externalID: ext, fingerprint: fp, severity: a.Labels["severity"], title: title, body: text, labels: a.Labels, resolved: resolved})
		}
		return out, nil
	case "webhook":
		var raw json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			return nil, httpx.Errf(http.StatusBadRequest, "bad_signal", "Webhook 请求不是合法 JSON: %v", err)
		}
		var objs []json.RawMessage
		if len(raw) > 0 && raw[0] == '[' {
			if err := json.Unmarshal(raw, &objs); err != nil {
				return nil, httpx.Errf(http.StatusBadRequest, "bad_signal", "Webhook 数组格式错误: %v", err)
			}
		} else {
			objs = []json.RawMessage{raw}
		}
		if len(objs) > MaxSignals {
			return nil, httpx.Errf(http.StatusBadRequest, "too_many_signals", "一次最多 %d 条信号", MaxSignals)
		}
		out := make([]parsed, 0, len(objs))
		for i, obj := range objs {
			var in struct {
				ID          string            `json:"id"`
				Title       string            `json:"title"`
				Severity    string            `json:"severity"`
				Labels      map[string]string `json:"labels"`
				Text        string            `json:"text"`
				Fingerprint string            `json:"fingerprint"`
			}
			if err := json.Unmarshal(obj, &in); err != nil {
				return nil, httpx.Errf(http.StatusBadRequest, "bad_signal", "第 %d 条信号格式错误: %v", i+1, err)
			}
			if in.ID == "" || len(in.ID) > 200 {
				return nil, httpx.Errf(http.StatusBadRequest, "bad_signal", "第 %d 条信号缺少 id 或 id 超过 200 字符", i+1)
			}
			fp := in.Fingerprint
			if fp == "" {
				fp = ids.SHA256(in.Title + "\x00" + fingerprint(in.Labels))
			}
			title := in.Title
			if title == "" {
				title = in.Labels["alertname"]
			}
			if in.Labels == nil {
				in.Labels = map[string]string{}
			}
			out = append(out, parsed{externalID: in.ID, fingerprint: fp, severity: in.Severity, title: title, body: in.Text, labels: in.Labels})
		}
		return out, nil
	}
	return nil, httpx.Errf(http.StatusBadRequest, "bad_source", "未知来源")
}

func fingerprint(labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+labels[k])
	}
	return ids.SHA256(strings.Join(parts, ","))[:16]
}
