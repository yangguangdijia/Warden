package api_test

import (
	"net/http"
	"testing"
)

func TestReplayAPI(t *testing.T) {
	e, token := newAPI(t)
	url := "/api/bots/order-sre/evals/replay"
	owner := token("alice")
	req := map[string]int{"version": 1}
	for _, tt := range []struct {
		user   string
		body   any
		status int
	}{{"carol", req, 403}, {"dave", req, 404}, {"alice", map[string]int{"version": 2}, 409}, {"alice", map[string]int{"version": 1, "score": 1}, 400}} {
		if code := e.call(t, token(tt.user), "POST", url, tt.body, nil); code != tt.status {
			t.Fatalf("%s got %d want %d", tt.user, code, tt.status)
		}
	}
	var result struct {
		ID      string
		Version int
		Score   float64
		Cases   []struct {
			ID     string
			Passed bool
		}
	}
	if code := e.call(t, owner, "POST", url, req, &result); code != http.StatusCreated || result.ID == "" || result.Score != 1 || len(result.Cases) != 3 || result.Version != 1 {
		t.Fatalf("HTTP %d: %+v", code, result)
	}
	for _, c := range result.Cases {
		if c.ID == "" || !c.Passed {
			t.Fatalf("case: %+v", c)
		}
	}
	var detail struct {
		Evals []struct {
			LastScore *float64 `json:"last_score"`
		}
		Bot struct {
			Level int `json:"trust_level"`
		}
	}
	if code := e.call(t, owner, "GET", "/api/bots/order-sre", nil, &detail); code != 200 || len(detail.Evals) != 1 || detail.Evals[0].LastScore == nil || *detail.Evals[0].LastScore != 1 || detail.Bot.Level != 2 {
		t.Fatalf("HTTP %d: %+v", code, detail)
	}
}
