package plans

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Requirement metadata limits (C7).
const (
	MaxLinks           = 5
	MaxAttachments     = 5
	MaxAttachmentBytes = 1 << 20
	// MaxRequestBody bounds POST /api/v3/requests and revisions: 5 base64 attachments plus text.
	MaxRequestBody = 8 << 20
)

// Priorities, highest first.
var Priorities = []string{"urgent", "high", "normal", "low"}

var priorityLabel = map[string]string{"urgent": "紧急", "high": "高", "normal": "普通", "low": "低"}

// PriorityOrderSQL ranks plan_requests.priority for ORDER BY (urgent first).
const PriorityOrderSQL = `CASE coalesce(req.priority,'normal') WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END`

// Attachment is a small text or image file attached to a requirement. Content (base64) is
// accepted on input only; drafts and digests keep the metadata and SHA-256 fingerprint.
type Attachment struct {
	Name    string `json:"name"`
	Mime    string `json:"mime"`
	Size    int    `json:"size"`
	SHA256  string `json:"sha256"`
	Content string `json:"content,omitempty"`
	data    []byte
}

// Source records where a requirement came from. It is set by the server only.
type Source struct {
	Kind  string `json:"kind"` // im | schedule | watch | conversation | mission
	Ref   string `json:"ref,omitempty"`
	Label string `json:"label,omitempty"`
}

var textMimes = []string{"text/plain", "text/markdown", "text/csv", "text/x-log", "text/xml", "application/json", "application/yaml", "application/x-yaml", "application/xml", "application/toml"}
var imageMimes = []string{"image/png", "image/jpeg", "image/gif", "image/webp"}
var shaFormat = regexp.MustCompile(`^[0-9a-f]{64}$`)

// IsImage reports whether the attachment is an image (served as bytes, never shown to the model).
func (a Attachment) IsImage() bool { return slices.Contains(imageMimes, a.Mime) }

func badMeta(format string, args ...any) error {
	return httpx.Errf(http.StatusBadRequest, "invalid_request", format, args...)
}

// normalizeMeta validates priority, due time, links and attachments.
func (details *Details) normalizeMeta(now time.Time) error {
	details.Priority = strings.TrimSpace(details.Priority)
	if details.Priority != "" && priorityLabel[details.Priority] == "" {
		return badMeta("优先级须为 低、普通、高 或 紧急")
	}
	if details.DueAt != nil {
		due := details.DueAt.UTC().Truncate(time.Second)
		if due.Before(now.Add(-30*24*time.Hour)) || due.After(now.AddDate(1, 0, 0)) {
			return badMeta("截止时间须在一年以内")
		}
		details.DueAt = &due
	}
	links := []string{}
	for _, raw := range details.Links {
		link := strings.TrimSpace(raw)
		if link == "" || slices.Contains(links, link) {
			continue
		}
		u, err := url.Parse(link)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || len(link) > 2048 ||
			strings.ContainsFunc(link, unicode.IsControl) {
			return badMeta("外部链接须为不含账号密码的 http/https 地址：%s", tasks.Clip(link, 80))
		}
		links = append(links, link)
	}
	if len(links) > MaxLinks {
		return badMeta("外部链接最多 %d 个", MaxLinks)
	}
	details.Links = nil
	if len(links) > 0 {
		details.Links = links
	}
	if len(details.Attachments) > MaxAttachments {
		return badMeta("附件最多 %d 个", MaxAttachments)
	}
	seen := map[string]bool{}
	out := make([]Attachment, 0, len(details.Attachments))
	for _, a := range details.Attachments {
		a.Name = path.Base(strings.ReplaceAll(strings.TrimSpace(a.Name), "\\", "/"))
		if a.Name == "" || a.Name == "." || a.Name == "/" || utf8.RuneCountInString(a.Name) > 128 || strings.ContainsFunc(a.Name, unicode.IsControl) {
			return badMeta("附件名称须为 1–128 个可见字符")
		}
		if a.Content != "" {
			data, err := base64.StdEncoding.DecodeString(a.Content)
			if err != nil || len(data) == 0 {
				return badMeta("附件 %s 内容无法读取", a.Name)
			}
			if len(data) > MaxAttachmentBytes {
				return badMeta("附件 %s 超过 1MB", a.Name)
			}
			mime, err := sniffMime(strings.ToLower(strings.TrimSpace(strings.Split(a.Mime, ";")[0])), data)
			if err != nil {
				return badMeta("附件 %s 不是文本或图片（png/jpeg/gif/webp）", a.Name)
			}
			sum := sha256.Sum256(data)
			a.Mime, a.Size, a.SHA256, a.Content, a.data = mime, len(data), hex.EncodeToString(sum[:]), "", data
		} else {
			a.SHA256 = strings.ToLower(strings.TrimSpace(a.SHA256))
			if !shaFormat.MatchString(a.SHA256) {
				return badMeta("附件 %s 缺少内容", a.Name)
			}
			a.Mime, a.Size = "", 0 // filled from the stored row
		}
		if seen[a.SHA256] {
			continue
		}
		seen[a.SHA256] = true
		out = append(out, a)
	}
	details.Attachments = nil
	if len(out) > 0 {
		details.Attachments = out
	}
	return nil
}

func sniffMime(declared string, data []byte) (string, error) {
	detected := strings.Split(http.DetectContentType(data), ";")[0]
	if slices.Contains(imageMimes, detected) {
		if declared != "" && declared != "application/octet-stream" && declared != detected {
			return "", errors.New("mime mismatch")
		}
		return detected, nil
	}
	if slices.Contains(imageMimes, declared) || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return "", errors.New("not text")
	}
	if slices.Contains(textMimes, declared) {
		return declared, nil
	}
	if declared == "" || declared == "application/octet-stream" || strings.HasPrefix(declared, "text/") {
		return "text/plain", nil
	}
	return "", errors.New("unsupported")
}

// storeAttachments persists new attachment content and resolves references to stored ones.
func storeAttachments(ctx context.Context, tx pgx.Tx, planID, userID string, list []Attachment) ([]Attachment, error) {
	out := make([]Attachment, 0, len(list))
	for _, a := range list {
		if a.data != nil {
			if _, err := tx.Exec(ctx, `INSERT INTO plan_attachments(plan_id,sha256,name,mime,size,content,uploaded_by) VALUES ($1,$2,$3,$4,$5,$6,$7)
				ON CONFLICT (plan_id,sha256) DO NOTHING`, planID, a.SHA256, a.Name, a.Mime, a.Size, a.data, userID); err != nil {
				return nil, err
			}
		} else if err := tx.QueryRow(ctx, `SELECT mime,size FROM plan_attachments WHERE plan_id=$1 AND sha256=$2`, planID, a.SHA256).Scan(&a.Mime, &a.Size); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, badMeta("附件 %s 不存在，请重新上传", a.Name)
			}
			return nil, err
		}
		a.Content, a.data = "", nil
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// contentFingerprint is what submission digests see of attachments: name, type, size, SHA-256.
func (details Details) forDigest() Details {
	if len(details.Attachments) == 0 {
		return details
	}
	list := make([]Attachment, len(details.Attachments))
	for i, a := range details.Attachments {
		list[i] = Attachment{Name: a.Name, Mime: a.Mime, Size: a.Size, SHA256: a.SHA256}
	}
	details.Attachments = list
	return details
}

// AttachmentContent returns one attachment of a plan the actor can see. Text is redacted;
// images are returned as stored (they never reach the model).
func (service Service) AttachmentContent(ctx context.Context, actorID, planID, sha string) (*Attachment, []byte, error) {
	if _, err := readPlan(ctx, service.Pool, actorID, planID, 0); err != nil {
		return nil, nil, err
	}
	// Attachments hold the requester's raw material: only the requester and the reviewers who can act
	// on the plan read them. The ledger roles that see every plan read-only do not.
	var actionable bool
	if err := service.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM plan_requests req JOIN bots b ON b.id=req.bot_id AND b.team=req.team
		JOIN users viewer ON viewer.id=$1 AND NOT viewer.disabled
		JOIN plan_revisions rev ON rev.plan_id=req.plan_id AND rev.revision=req.current_revision
		WHERE req.plan_id=$2 AND `+planActionable+`)`, actorID, planID).Scan(&actionable); err != nil {
		return nil, nil, err
	}
	if !actionable {
		return nil, nil, httpx.Errf(404, "attachment_not_found", "附件不存在")
	}
	var a Attachment
	var data []byte
	err := service.Pool.QueryRow(ctx, `SELECT name,mime,size,sha256,content FROM plan_attachments WHERE plan_id=$1 AND sha256=$2`, planID, strings.ToLower(sha)).
		Scan(&a.Name, &a.Mime, &a.Size, &a.SHA256, &data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, httpx.Errf(404, "attachment_not_found", "附件不存在")
	}
	if err != nil {
		return nil, nil, err
	}
	if !a.IsImage() {
		data = []byte(Redact(string(data)))
	}
	return &a, data, nil
}

// composeTaskInput builds the model-facing task input: requirement text plus metadata and
// redacted attachment text, clipped to tasks.MaxInput. intent is the trusted text change
// intent is read from (the requester's own words, never attachment or signal content).
func composeTaskInput(ctx context.Context, query db.Querier, plan *Plan) (string, string, error) {
	d := plan.Draft
	intent := d.Input
	if d.IntentInput != "" {
		intent = d.IntentInput
	}
	var b strings.Builder
	b.WriteString(Redact(d.Input))
	meta := []string{}
	if d.Priority != "" {
		meta = append(meta, "优先级："+priorityLabel[d.Priority])
	}
	if d.DueAt != nil {
		meta = append(meta, "截止："+d.DueAt.In(time.FixedZone("CST", 8*3600)).Format("2006-01-02 15:04")+"（UTC+8）")
	}
	for _, link := range d.Links {
		meta = append(meta, "参考链接："+Redact(link))
	}
	if len(meta) > 0 {
		b.WriteString("\n\n【需求信息】\n" + strings.Join(meta, "\n"))
	}
	for _, a := range d.Attachments {
		if a.IsImage() {
			fmt.Fprintf(&b, "\n\n【附件 %s（图片，%d 字节，仅供评审人在 Web 查看）】", a.Name, a.Size)
			continue
		}
		var data []byte
		if err := query.QueryRow(ctx, `SELECT content FROM plan_attachments WHERE plan_id=$1 AND sha256=$2`, plan.PlanID, a.SHA256).Scan(&data); err != nil {
			return "", "", err
		}
		fmt.Fprintf(&b, "\n\n【附件 %s（已脱敏）】\n%s", a.Name, Redact(string(data)))
	}
	input := b.String()
	if utf8.RuneCountInString(input) > tasks.MaxInput {
		const note = "\n…（内容过长已截断，完整附件见 Web 方案详情）"
		input = string([]rune(input)[:tasks.MaxInput-utf8.RuneCountInString(note)]) + note
	}
	return input, tasks.Clip(intent, tasks.MaxInput), nil
}

// RequestSummary is one row of "my requests".
type RequestSummary struct {
	PlanID    string     `json:"planId"`
	Revision  int        `json:"revision"`
	Status    string     `json:"status"`
	Input     string     `json:"input"`
	Bot       string     `json:"bot"`
	Priority  string     `json:"priority"`
	DueAt     *time.Time `json:"dueAt,omitempty"`
	Reviewer  string     `json:"reviewer,omitempty"`
	TaskID    string     `json:"taskId,omitempty"`
	Source    *Source    `json:"source,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	ExpiresAt time.Time  `json:"expiresAt"`
}

// ListMine returns the actor's own requirements: open ones first, then by priority, due time and recency.
func (service Service) ListMine(ctx context.Context, actor *bots.User, limit int) ([]RequestSummary, error) {
	if limit < 1 || limit > 200 {
		return nil, httpx.Errf(400, "invalid_limit", "limit 须为 1 至 200 的整数")
	}
	rows, err := service.Pool.Query(ctx, `SELECT s.* FROM (SELECT req.plan_id::text, rev.revision,
		CASE WHEN dec.decision='approve' THEN 'approved' WHEN dec.decision='reject' THEN 'rejected' WHEN dec.decision='return' THEN 'changes_requested'
		WHEN rev.expires_at<=clock_timestamp() THEN 'expired' ELSE rev.intake_status END AS status,
		rev.draft->>'input', b.name, req.priority, req.due_at, coalesce(rv.username,''), coalesce(g.task_id::text,''),
		CASE WHEN req.source='{}'::jsonb THEN NULL ELSE req.source END, req.created_at, rev.expires_at,
		`+PriorityOrderSQL+` AS rank
		FROM plan_requests req JOIN bots b ON b.id=req.bot_id AND b.team=req.team
		JOIN users viewer ON viewer.id=$1 AND NOT viewer.disabled
		JOIN plan_revisions rev ON rev.plan_id=req.plan_id AND rev.revision=req.current_revision
		LEFT JOIN plan_decisions dec ON dec.plan_id=rev.plan_id AND dec.revision=rev.revision
		LEFT JOIN users rv ON rv.id=rev.reviewer_id
		LEFT JOIN execution_grants g ON g.plan_id=rev.plan_id AND g.revision=rev.revision
		WHERE req.requested_by=viewer.id AND ((b.team='' AND b.owner_id=viewer.id) OR (b.team<>'' AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=viewer.id AND ut.team=b.team)))) s
		ORDER BY (s.status IN ('approved','rejected','expired')), s.rank, s.due_at ASC NULLS LAST, s.created_at DESC, s.plan_id
		LIMIT $2`, actor.ID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RequestSummary{}
	for rows.Next() {
		var r RequestSummary
		var rank int
		if err := rows.Scan(&r.PlanID, &r.Revision, &r.Status, &r.Input, &r.Bot, &r.Priority, &r.DueAt, &r.Reviewer, &r.TaskID, &r.Source, &r.CreatedAt, &r.ExpiresAt, &rank); err != nil {
			return nil, err
		}
		r.Input = tasks.Clip(r.Input, 120)
		out = append(out, r)
	}
	return out, rows.Err()
}
