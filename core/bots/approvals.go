package bots

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Decision is one approver's vote.
type Decision struct {
	User     string    `json:"user"`
	Role     string    `json:"role"`
	Decision string    `json:"decision"` // approve | reject
	Comment  string    `json:"comment"`
	At       time.Time `json:"at"`
}

// canAct returns the required role the user can fill for this approval.
func canAct(u *User, role, ownerID, requester string) bool {
	switch role {
	case "owner":
		return u.ID == ownerID || u.Has("admin")
	case "admin", "security":
		return u.Has(role) && u.Username != requester
	}
	return false
}

// Decide records a vote; when all required roles approve, the approval takes effect.
func (s *Service) Decide(ctx context.Context, u *User, id, decision, comment string) (string, error) {
	if decision != "approve" && decision != "reject" {
		return "", httpx.Errf(http.StatusBadRequest, "bad_decision", "decision 只能是 approve 或 reject")
	}
	var status string
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var kind, target, requester string
		var required []string
		var decisions []Decision
		var botID, taskID *string
		var exp *time.Time
		if err := tx.QueryRow(ctx, `SELECT kind, target_id, bot_id, task_id, required, decisions, status, requested_by, expires_at FROM approvals WHERE id=$1 FOR UPDATE`, id).
			Scan(&kind, &target, &botID, &taskID, &required, &decisions, &status, &requester, &exp); err != nil {
			return httpx.Errf(http.StatusNotFound, "approval_not_found", "审批单不存在")
		}
		if status != "pending" {
			return httpx.Errf(http.StatusConflict, "approval_closed", "审批单状态为 %s", status)
		}
		if exp != nil && time.Now().After(*exp) {
			_, _ = tx.Exec(ctx, `UPDATE approvals SET status='expired', decided_at=now() WHERE id=$1`, id)
			return httpx.Errf(http.StatusConflict, "approval_expired", "审批单已过期")
		}
		ownerID := ""
		if botID != nil {
			_ = tx.QueryRow(ctx, `SELECT owner_id FROM bots WHERE id=$1`, *botID).Scan(&ownerID)
		}
		done := map[string]bool{}
		for _, d := range decisions {
			if d.Decision == "approve" {
				done[d.Role] = true
			}
			if d.User == u.Username {
				return httpx.Errf(http.StatusConflict, "already_decided", "你已经处理过该审批")
			}
		}
		role := ""
		for _, r := range required {
			if !done[r] && canAct(u, r, ownerID, requester) {
				role = r
				break
			}
		}
		if role == "" {
			return forbid("你不具备该审批所需的角色（需要 %s）", strings.Join(required, " + "))
		}
		if kind == "charter_change" {
			if _, err := tx.Exec(ctx, `SELECT id FROM bots WHERE id=$1 FOR UPDATE`, target); err != nil {
				return err
			}
		}
		decisions = append(decisions, Decision{User: u.Username, Role: role, Decision: decision, Comment: comment, At: time.Now().UTC()})
		done[role] = decision == "approve"
		status = "pending"
		if decision == "reject" {
			status = "rejected"
		} else if !slices.ContainsFunc(required, func(r string) bool { return !done[r] }) {
			status = "approved"
		}
		if _, err := tx.Exec(ctx, `UPDATE approvals SET decisions=$2, status=$3, decided_at = CASE WHEN $3<>'pending' THEN now() END WHERE id=$1`, id, decisions, status); err != nil {
			return err
		}
		approvers := []string{}
		for _, d := range decisions {
			approvers = append(approvers, d.User)
		}
		if err := audit.Append(ctx, tx, audit.Entry{Actor: "user:" + u.Username, Action: "approval." + decision, Target: "approval:" + id,
			Detail: map[string]any{"kind": kind, "role": role, "comment": comment, "status": status}}); err != nil {
			return err
		}
		if status == "pending" {
			return nil
		}
		return s.effect(ctx, tx, id, kind, target, taskID, status, strings.Join(approvers, ","))
	})
	return status, err
}

func (s *Service) effect(ctx context.Context, tx pgx.Tx, approvalID, kind, target string, taskID *string, status, approvers string) error {
	switch kind {
	case "bot_application":
		if status == "approved" {
			_, err := s.createBot(ctx, tx, target, approvers)
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE bot_applications SET status='rejected', updated_at=now() WHERE id=$1`, target)
		return err
	case "charter_change":
		var version int
		if err := tx.QueryRow(ctx, `SELECT v.version FROM approvals a JOIN bot_versions v ON v.bot_id=a.bot_id AND v.version=(a.summary->>'version')::int JOIN charters c ON c.id=v.charter_id AND c.digest=a.digest WHERE a.id=$1 AND v.bot_id=$2 AND v.status='pending'`, approvalID, target).Scan(&version); err != nil {
			return errors.New("没有待审批的版本")
		}
		if status != "approved" {
			_, err := tx.Exec(ctx, `UPDATE bot_versions SET status='rejected' WHERE bot_id=$1 AND version=$2`, target, version)
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE bot_versions SET status='superseded' WHERE bot_id=$1 AND status='active'`, target); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE bot_versions SET status='active', approved_at=now() WHERE bot_id=$1 AND version=$2`, target, version); err != nil {
			return err
		}
		var oldVersion, trust int
		if err := tx.QueryRow(ctx, `SELECT current_version,trust_level FROM bots WHERE id=$1`, target).Scan(&oldVersion, &trust); err != nil {
			return err
		}
		if err := activateVersion(ctx, tx, target, oldVersion, version, trust, "system:core"); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "system:core", ApprovedBy: approvers, Action: "charter.activate", Target: "bot:" + target,
			Detail: map[string]any{"version": version}})
	case "tool":
		if taskID == nil {
			return nil
		}
		_, err := tx.Exec(ctx, `UPDATE tasks SET status='running', lease_owner='', lease_until=NULL, updated_at=now() WHERE id=$1 AND status='waiting_approval'`, *taskID)
		return err
	}
	return fmt.Errorf("unknown approval kind %s", kind)
}
