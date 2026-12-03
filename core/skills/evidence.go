// Package skills compiles bounded, read-only workflows from observed gateway calls.
// It is a task producer, never a tool executor.
package skills

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

const minEvidence = 3
const maxEvidence = 12
const maxSteps = 8

var allowedTools = []string{"k8s.read.pods", "k8s.read.events", "k8s.read.deployments"}
var targetRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var errEvidence = httpx.Errf(422, "invalid_evidence", "需要当前 Bot 版本已完成任务的已验证只读步骤（同一目标、相同步骤顺序）")

// Params is the entire parameter language: two literal resource labels; no templates or code.
type Params struct {
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
}

func (p Params) valid() bool {
	return targetRE.MatchString(p.Cluster) && targetRE.MatchString(p.Namespace)
}

type Workflow struct {
	Format string   `json:"format"`
	Tools  []string `json:"tools"`
}

func (w Workflow) valid() bool {
	return w.Format == "namespace-reads/v1" && len(w.Tools) > 0 && len(w.Tools) <= maxSteps && !slices.ContainsFunc(w.Tools, func(t string) bool { return !slices.Contains(allowedTools, t) })
}

type Case struct {
	TaskID string   `json:"taskId"`
	Calls  []string `json:"calls"`
	Sample string   `json:"sample"`
}
type Evaluation struct {
	Method string `json:"method"`
	Cases  []Case `json:"cases"`
}
type observed struct {
	Tool   string
	Params Params
	ID     string
}

// Read the maximal eligible leading sequence. Never splice out errors, unsafe steps or
// unsupported arguments and continue at a later point. All selected calls must match
// the verifier's criterion and be the sole gateway call in their source step.
func trajectory(ctx context.Context, q db.Querier, bot string, version int, id string) ([]observed, error) {
	rows, err := q.Query(ctx, `SELECT s.idx,s.status,s.verified,s.criteria->>'type',coalesce(s.criteria->>'tool',''),
 c.id::text,c.tool,c.args,coalesce(c.risk='read' AND c.status='ok' AND c.decision='allow' AND NOT c.dry_run AND c.bot_id=t.bot_id,false),
 (SELECT count(*) FROM tool_calls x WHERE x.task_id=s.task_id AND x.step_idx=s.idx)
 FROM tasks t JOIN task_steps s ON s.task_id=t.id LEFT JOIN LATERAL
 (SELECT * FROM tool_calls x WHERE x.task_id=s.task_id AND x.step_idx=s.idx ORDER BY x.created_at,x.id LIMIT 1) c ON true
 WHERE t.id::text=$1 AND t.bot_id=$2 AND t.bot_version=$3 AND t.status='completed' AND t.source<>'skill'
 ORDER BY s.idx LIMIT 9`, id, bot, version)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var path []observed
	for rows.Next() {
		var idx, n int
		var state, criterionTool string
		var criterion, call, tool *string
		var verified, ok bool
		var args []byte
		if err = rows.Scan(&idx, &state, &verified, &criterion, &criterionTool, &call, &tool, &args, &ok, &n); err != nil {
			return nil, err
		}
		if idx != len(path) || state != "done" || !verified || criterion == nil || *criterion != "tool_succeeded" || n != 1 || !ok || tool == nil || criterionTool != *tool || !slices.Contains(allowedTools, *tool) {
			break
		}
		var m map[string]string
		if json.Unmarshal(args, &m) != nil || len(m) != 2 {
			break
		}
		p := Params{m["cluster"], m["namespace"]}
		if !p.valid() || len(path) > 0 && p != path[0].Params {
			break
		}
		if len(path) == maxSteps {
			return nil, errEvidence
		}
		path = append(path, observed{*tool, p, *call})
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(path) == 0 {
		return nil, errEvidence
	}
	return path, nil
}
func compile(path []observed) Workflow {
	w := Workflow{Format: "namespace-reads/v1"}
	for _, c := range path {
		w.Tools = append(w.Tools, c.Tool)
	}
	return w
}

type Call struct {
	Tool string `json:"tool"`
	Args Params `json:"args"`
}

func (w Workflow) bind(p Params) ([]Call, error) {
	if !w.valid() || !p.valid() {
		return nil, httpx.Errf(400, "invalid_binding", "参数只允许具体的集群名和命名空间名")
	}
	out := make([]Call, len(w.Tools))
	for i, t := range w.Tools {
		out[i] = Call{t, p}
	}
	return out, nil
}

// Keep one training trajectory and replay the bound workflow against each other
// distinct trajectory. Evaluation is structural, not a claim about diagnosis quality.
func evaluate(ctx context.Context, q db.Querier, bot string, version int, taskIDs []string) (Workflow, Evaluation, error) {
	var w Workflow
	ev := Evaluation{Method: "held-out-call-replay/v1"}
	seen := map[string]bool{}
	if len(taskIDs) < minEvidence || len(taskIDs) > maxEvidence {
		return w, ev, httpx.Errf(422, "evidence_count", "请选择 3 至 12 个不同的成功任务")
	}
	for i, id := range taskIDs {
		if seen[id] {
			return w, ev, errEvidence
		}
		seen[id] = true
		path, err := trajectory(ctx, q, bot, version, id)
		if err != nil {
			return w, ev, err
		}
		sample := "held-out"
		if i == 0 {
			w = compile(path)
			sample = "training"
		}
		calls, err := w.bind(path[0].Params)
		if err != nil || len(calls) != len(path) {
			return w, ev, errEvidence
		}
		c := Case{TaskID: id, Sample: sample}
		for j, actual := range path {
			if calls[j] != (Call{actual.Tool, actual.Params}) {
				return w, ev, errEvidence
			}
			c.Calls = append(c.Calls, actual.ID)
		}
		ev.Cases = append(ev.Cases, c)
	}
	return w, ev, nil
}
func digest(bot string, version int, w Workflow, ev Evaluation) string {
	b, _ := json.Marshal([]any{bot, version, w, ev})
	return ids.SHA256(string(b))
}

// Candidates groups a bounded window by exactly the signature used in evaluation.
type Candidate struct {
	Tools []string `json:"tools"`
	Tasks []string `json:"tasks"`
}

func candidates(ctx context.Context, tx pgx.Tx, bot string, version int) ([]Candidate, error) {
	rows, err := tx.Query(ctx, `SELECT id::text FROM tasks WHERE bot_id=$1 AND bot_version=$2 AND status='completed' AND source<>'skill' ORDER BY created_at DESC,id LIMIT 60`, bot, version)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	groups := []Candidate{}
	byKey := map[string]int{}
	for _, id := range ids {
		path, err := trajectory(ctx, tx, bot, version, id)
		if errors.Is(err, errEvidence) {
			continue
		}
		if err != nil {
			return nil, err
		}
		w := compile(path)
		key := strings.Join(w.Tools, ",")
		n, exists := byKey[key]
		if !exists {
			n = len(groups)
			byKey[key] = n
			groups = append(groups, Candidate{Tools: w.Tools})
		}
		if len(groups[n].Tasks) < maxEvidence {
			groups[n].Tasks = append(groups[n].Tasks, id)
		}
	}
	return groups, nil
}
