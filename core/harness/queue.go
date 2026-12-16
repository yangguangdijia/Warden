// core/harness/queue.go
package harness

import (
	"context"
	"encoding/json"
	"fmt"
)

func queueCalls(s *Step, calls []call) {
	for _, c := range calls {
		b, _ := json.Marshal(c.Args)
		done := false
		for _, e := range s.Entries {
			if e.Kind == "call" && e.Status == "ok" && e.Tool == c.Tool {
				old, _ := json.Marshal(e.Args)
				done = done || string(old) == string(b)
			}
		}
		if !done {
			s.Entries = append(s.Entries, Entry{Kind: "queued", Tool: c.Tool, Args: c.Args})
		}
	}
}

func (h *Harness) runQueued(ctx context.Context, t *task, s *Step) string {
	for i := 0; i < len(s.Entries); i++ {
		e := s.Entries[i]
		if e.Kind != "queued" && e.Kind != "pending" && e.Kind != "retry" {
			continue
		}
		if e.Kind == "pending" {
			var status string
			if err := h.pool.QueryRow(ctx, `SELECT status FROM approvals WHERE id=$1`, e.Approval).Scan(&status); err != nil {
				return "failed"
			}
			if status == "pending" {
				s.Status = "waiting"
				return "waiting"
			}
			if status != "approved" {
				s.Entries[i].Kind = "resolved"
				for j := range t.Notes.Proposals {
					if t.Notes.Proposals[j].Approval == e.Approval {
						t.Notes.Proposals[j].Status = "rejected"
					}
				}
				t.Notes.fact(fmt.Sprintf("变更未获批准（%s），未执行", status), e.Tool, e.ToolCall)
				continue
			}
		}
		c := call{Tool: e.Tool, Args: e.Args}
		res, err := h.invoke(ctx, t, s, c, e.Approval)
		if err != nil {
			s.Entries[i].Kind = "resolved"
			s.Entries = append(s.Entries, Entry{Kind: "feedback", Tool: c.Tool, Text: err.Error()})
			return "failed" // 响应未知时不自动重做可能已经执行的变更。
		}
		switch res.Status {
		case "busy":
			s.Entries[i].BusyCount++
			s.Entries[i].Kind, s.Status = "retry", "busy"
			h.apply(t, s, c, res)
			if s.Entries[i].BusyCount > 20 {
				s.Entries[i].Kind, s.Status = "resolved", "failed"
				t.Notes.fact("资源持续占用，超过20次重试，转人工处理", c.Tool, res.ToolCallID)
				return "failed"
			}
			return "busy"
		case "approval_required":
			s.Entries[i].Kind, s.Entries[i].Approval = "pending", res.ApprovalID
			s.Entries[i].ToolCall, s.Entries[i].Text = res.ToolCallID, planSummary(res)
			s.Status = "waiting"
			t.Notes.Proposals = append(t.Notes.Proposals, Proposal{Tool: c.Tool, Args: c.Args, Summary: planSummary(res), Status: "approval_required", Approval: res.ApprovalID})
			idx := s.Idx
			Event(ctx, h.pool, t.ID, "approval.wait", &idx, map[string]any{"approvalId": res.ApprovalID, "tool": c.Tool})
			rollback := "无"
			if res.Plan != nil {
				rollback = res.Plan.Rollback
			}
			h.say(ctx, t, fmt.Sprintf("需要审批才能继续：%s。风险 %s，回滚方式：%s。请在审批中心处理。", planSummary(res), res.Risk, rollback),
				[]map[string]any{{"approvalId": res.ApprovalID, "toolCall": res.ToolCallID}})
			return "waiting"
		case "denied":
			s.Entries[i].Kind = "resolved"
			h.apply(t, s, c, res)
			if len(res.Reasons) > 0 && res.Reasons[0] == "plan_deviation" {
				s.Status = "failed"
				return "deviation"
			}
		default:
			s.Entries[i].Kind = "resolved"
			h.apply(t, s, c, res)
			if e.Approval != "" {
				t.Notes.Proposals = dedupe(t.Notes.Proposals, e.Approval)
			}
		}
	}
	return "done"
}

func (h *Harness) resume(ctx context.Context, t *task, s *Step) string {
	outcome := h.runQueued(ctx, t, s)
	if outcome != "done" {
		return outcome
	}
	if !verify(s) && !s.Criteria.Optional {
		s.Status = "failed"
		return "failed"
	}
	s.Status, s.Verified = "done", s.Criteria.Type != "" && s.Criteria.Type != "none" && verify(s)
	idx := s.Idx
	Event(ctx, h.pool, t.ID, "step.done", &idx, map[string]any{"verified": s.Verified})
	return "done"
}
