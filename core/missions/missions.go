// core/missions/missions.go

// Package missions creates and advances task networks. It never calls tools (B6): it only
// creates tasks and moves their status, so every side effect still passes the gateway.
package missions

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Limits (spec section 9.1).
const (
	MaxTasks      = 8
	MaxTotalTasks = 16
	MaxAutoMatch  = 3
)

// Active task statuses; a mission with any of them is still running.
var Active = []string{"blocked", "queued", "planning", "running", "waiting_approval", "paused"}

type Item struct {
	Bot       string `json:"bot"`
	Input     string `json:"input,omitempty"`
	DependsOn []int  `json:"dependsOn,omitempty"`
}

type Request struct {
	Title string `json:"title"`
	Input string `json:"input"`
	Tasks []Item `json:"tasks"`
	Auto  bool   `json:"auto"`
	Relay bool   `json:"relay"`
}

type Candidate struct {
	BotID       string   `json:"botId"`
	Name        string   `json:"name"`
	DisplayName string   `json:"displayName"`
	Role        string   `json:"role"`
	Score       int      `json:"score"`
	Reasons     []string `json:"reasons"`
	trust       int
}

type CreatedTask struct {
	ID        string   `json:"id"`
	Bot       string   `json:"bot"`
	Status    string   `json:"status"`
	DependsOn []string `json:"dependsOn"`
}

type Created struct {
	ID     string        `json:"id"`
	Title  string        `json:"title"`
	Status string        `json:"status"`
	Tasks  []CreatedTask `json:"tasks"`
}

// SummaryItem is one task in missions.summary.
type SummaryItem struct {
	Task       string `json:"task"`
	Bot        string `json:"bot"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
}

type Service struct{ Pool *pgxpool.Pool }

// visibleBot mirrors core/api: owner, same non-empty team, admin or security.
const visibleBot = `(b.owner_id=$1::uuid OR (b.team<>'' AND b.team=$2) OR $3)`

func vis(u *bots.User) []any { return []any{u.ID, u.Team, u.Has("admin") || u.Has("security")} }

func bad(code, f string, a ...any) error { return httpx.Errf(http.StatusBadRequest, code, f, a...) }

// Visible: the requester, admin/security, or anyone who can see one of the mission's Bots.
func (s *Service) Visible(ctx context.Context, u *bots.User, id string) (bool, error) {
	var ok bool
	err := s.Pool.QueryRow(ctx, `SELECT m.requested_by=$1::uuid OR $3 OR EXISTS (
		SELECT 1 FROM tasks t JOIN bots b ON b.id=t.bot_id WHERE t.mission_id=m.id AND `+visibleBot+`)
		FROM missions m WHERE m.id::text=$4`, append(vis(u), id)...).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return ok, err
}

func validate(items []Item, relay bool) ([]Item, error) {
	if len(items) == 0 {
		return nil, bad("no_match", "没有匹配的 Bot")
	}
	if len(items) > MaxTasks {
		return nil, bad("too_many_tasks", "一次最多派发 %d 个任务", MaxTasks)
	}
	out := make([]Item, len(items))
	for i, it := range items {
		it.Bot = strings.TrimSpace(it.Bot)
		if it.Bot == "" {
			return nil, bad("bad_bot", "第 %d 个任务没有指定 Bot", i+1)
		}
		if len([]rune(it.Input)) > tasks.MaxInput {
			return nil, bad("bad_input", "第 %d 个任务的内容超过 %d 字", i+1, tasks.MaxInput)
		}
		if relay {
			it.DependsOn = nil
			if i > 0 {
				it.DependsOn = []int{i - 1}
			}
		}
		seen := map[int]bool{}
		for _, d := range it.DependsOn {
			if d < 0 || d >= i || seen[d] {
				return nil, bad("bad_dependency", "第 %d 个任务的依赖只能指向排在前面的任务且不能重复", i+1)
			}
			seen[d] = true
		}
		out[i] = it
	}
	return out, nil
}

// Create validates the request and writes the mission and its tasks in one transaction.
func (s *Service) Create(ctx context.Context, u *bots.User, req Request, source string) (*Created, error) {
	input := strings.TrimSpace(req.Input)
	if input == "" || len([]rune(input)) > tasks.MaxInput {
		return nil, bad("bad_input", "任务需求不能为空且不超过 %d 字", tasks.MaxInput)
	}
	items := req.Tasks
	if req.Auto || len(items) == 0 {
		list, err := s.Match(ctx, u, input)
		if err != nil {
			return nil, err
		}
		items = nil
		for _, c := range list {
			items = append(items, Item{Bot: c.Name})
		}
	}
	items, err := validate(items, req.Relay)
	if err != nil {
		return nil, err
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = tasks.Clip(input, 60)
	}
	out := &Created{Title: title, Status: "running"}
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO missions(title, input, requested_by, source) VALUES ($1,$2,$3,$4) RETURNING id::text`,
			title, input, u.ID, source).Scan(&out.ID); err != nil {
			return err
		}
		ids := make([]string, len(items))
		for i, it := range items {
			var botID, status string
			if err := tx.QueryRow(ctx, `SELECT b.id::text, b.status FROM bots b WHERE b.name=$4 AND `+visibleBot,
				append(vis(u), it.Bot)...).Scan(&botID, &status); err != nil {
				if !errors.Is(err, pgx.ErrNoRows) {
					return err
				}
				return bad("bot_not_found", "Bot %s 不存在或你无权使用", it.Bot)
			}
			if status != "running" {
				return httpx.Errf(http.StatusConflict, "bot_not_running", "Bot %s 当前状态为 %s，不能接收任务", it.Bot, status)
			}
			content := strings.TrimSpace(it.Input)
			if content == "" {
				content = input
			}
			deps := []string{}
			for _, d := range it.DependsOn {
				deps = append(deps, ids[d])
			}
			id, err := tasks.Insert(ctx, tx, tasks.Spec{BotID: botID, RequestedBy: u.ID, Source: "mission", Input: content,
				MissionID: out.ID, DependsOn: deps})
			if err != nil {
				return err
			}
			ids[i] = id
			st := "queued"
			if len(deps) > 0 {
				st = "blocked"
			}
			out.Tasks = append(out.Tasks, CreatedTask{ID: id, Bot: it.Bot, Status: st, DependsOn: deps})
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + u.Username, Action: "mission.create", Target: "mission:" + out.ID,
			Detail: map[string]any{"title": title, "tasks": len(items), "auto": req.Auto || len(req.Tasks) == 0, "relay": req.Relay, "source": source}})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
