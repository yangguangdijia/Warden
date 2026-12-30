package api

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/releasegate"
	"github.com/yangguangdijia/warden/core/roles"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func (s *Server) roleTemplateRoutes(m *http.ServeMux) {
	m.Handle("GET /api/role-templates", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		return ok(w, map[string]any{"templates": roles.PreviewTemplates(), "mode": "preview_only"})
	}))
	m.Handle("POST /api/role-templates/{name}/preview", h(s.previewRoleTemplate))
	m.Handle("POST /api/role-templates/bundles/verify", h(s.verifyRoleTemplate))
	m.Handle("POST /api/role-templates/{name}/compare", h(s.compareRoleTemplate))
}

type roleTemplateInput struct {
	Version string            `json:"version"`
	Name    string            `json:"name"`
	Trigger string            `json:"trigger"`
	Params  map[string]string `json:"params"`
	Tools   *[]string         `json:"tools,omitempty"`
}

func (s *Server) previewRoleTemplate(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	var in roleTemplateInput
	body, err := httpx.ReadBody(w, r, 16<<10)
	if err != nil {
		return err
	}
	if err := roles.DecodeTemplateJSON(body, &in); err != nil {
		return httpx.Errf(http.StatusBadRequest, "invalid_template_params", "预览请求格式无效")
	}
	all := roles.PreviewTemplates()
	i := slices.IndexFunc(all, func(t roles.Template) bool { return t.Role.Name == r.PathValue("name") })
	if i < 0 {
		return httpx.Errf(http.StatusNotFound, "template_not_found", "岗位模板不存在")
	}
	t := all[i]
	if in.Version != t.Role.Version {
		return httpx.Errf(http.StatusConflict, "template_version_changed", "岗位模板版本不匹配")
	}
	if err := t.ValidatePreview(); err != nil {
		return err
	}
	if err := t.BindParams(in.Params, in.Trigger); err != nil {
		return httpx.Errf(http.StatusBadRequest, "invalid_template_params", "%v", err)
	}
	subject, err := releasegate.Bind(releasegate.Template, t.Role.Name, t.Role.Version, t)
	if err != nil {
		return err
	}
	// Even an administrator only gets a draft scoped to their own explicit resource permission.
	v := viewer(u)
	v.Privileged, v.Auditor = false, false
	resource, err := s.env.Get(r.Context(), v, in.Params["resource"])
	if err != nil {
		return err
	}
	expected := ""
	for _, p := range t.Params {
		if p.Name == "resource" && p.Type == "resource" {
			expected = p.ResourceKind
			break
		}
	}
	if resource.Status != "confirmed" || resource.Type != expected || resource.Target == nil {
		return httpx.Errf(http.StatusConflict, "template_resource_unavailable", "模板需要已确认且可限定范围的相应类型资源")
	}
	scope := resource.Target.Scope
	for _, pair := range [][2][]string{{u.Scopes.Clusters, scope.Clusters}, {u.Scopes.Namespaces, scope.Namespaces}, {u.Scopes.Repos, scope.Repos}, {u.Scopes.Metrics, scope.Metrics}} {
		for _, val := range pair[1] {
			if val == "" || strings.Contains(val, "*") || !charter.MatchAny(pair[0], val) {
				return httpx.Errf(http.StatusForbidden, "template_scope_forbidden", "资源超出申请人明确范围")
			}
		}
	}
	allowed := slices.Clone(t.Role.Capabilities.Readonly)
	if in.Tools != nil {
		allowed = slices.Clone(*in.Tools)
	}
	c := &charter.Charter{APIVersion: "warden/v1", Kind: "Charter", Metadata: charter.Metadata{Name: in.Name, Owner: u.Username, Team: u.Team}, Spec: charter.Spec{
		Role: t.Role.Name, Scope: scope, Autonomy: charter.Autonomy{Level: "L0", MaxLevel: "L0"}, Tools: charter.Tools{Allow: allowed, Deny: t.Role.Deny}, Risk: charter.Risk{Change: "forbidden", High: "forbidden"},
		MustAskHuman: t.Role.MustAskHuman, Sandbox: charter.Sandbox{MaxLevel: "S0"}, Budget: charter.Budget{MonthlyTokensCNY: t.Role.Budget.MonthlyTokensCNY}, Output: charter.Output{Language: t.Role.Output.Language, Format: t.Role.Output.Format},
	}}
	if !t.AllowsPreview(c) {
		return httpx.Errf(http.StatusBadRequest, "template_capability_expanded", "草稿权限只能收窄")
	}
	if len(allowed) == 0 {
		// Validate the common Charter fields without returning a tool that was not selected.
		candidate := *c
		candidate.Spec.Tools.Allow = []string{"k8s.read.pods"}
		if err := candidate.Validate(); err != nil {
			return httpx.Errf(http.StatusBadRequest, "invalid_template_charter", "%v", err)
		}
		// A DBA or zero-tool preview is intentionally not a Charter accepted by the runtime.
		proposal, err := json.Marshal(c)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"mode": "preview_only", "derivedFrom": subject, "charterProposal": json.RawMessage(proposal), "resourceId": resource.ID, "trigger": in.Trigger, "selectedMode": in.Params["mode"], "activatable": false, "status": "no_registered_tool", "shadow": "not_started"})
	}
	if err := c.Validate(); err != nil {
		return httpx.Errf(http.StatusBadRequest, "invalid_template_charter", "%v", err)
	}
	return ok(w, map[string]any{"mode": "preview_only", "derivedFrom": subject, "charterYaml": c.YAML(), "resourceId": resource.ID, "trigger": in.Trigger, "selectedMode": in.Params["mode"], "activatable": false, "status": "requires_release_and_approval", "shadow": "not_started"})
}

func templateKeys() (map[string]ed25519.PublicKey, error) {
	var configured map[string]string
	raw := os.Getenv("WARDEN_TEMPLATE_TRUSTED_KEYS")
	if len(raw) > 16<<10 || roles.DecodeTemplateJSON([]byte(raw), &configured) != nil || len(configured) == 0 || len(configured) > 64 {
		return nil, httpx.Errf(http.StatusConflict, "template_keys_unavailable", "未配置有效的岗位模板验证公钥")
	}
	keys := make(map[string]ed25519.PublicKey, len(configured))
	for id, encoded := range configured {
		b, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, httpx.Errf(http.StatusConflict, "template_keys_unavailable", "未配置有效的岗位模板验证公钥")
		}
		keys[id] = ed25519.PublicKey(b)
	}
	return keys, nil
}

func readRoleBundle(w http.ResponseWriter, r *http.Request, u *bots.User) (roles.VerifiedTemplate, error) {
	if !u.Has("admin") && !u.Has("security") {
		return roles.VerifiedTemplate{}, httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员或安全角色")
	}
	keys, err := templateKeys()
	if err != nil {
		return roles.VerifiedTemplate{}, err
	}
	body, err := httpx.ReadBody(w, r, roles.MaxTemplateBundle)
	if err != nil {
		return roles.VerifiedTemplate{}, err
	}
	bundle, err := roles.VerifyTemplateBundle(bytes.NewReader(body), keys)
	if err != nil {
		return roles.VerifiedTemplate{}, httpx.Errf(http.StatusBadRequest, "template_bundle_rejected", "%v", err)
	}
	return bundle, nil
}

func (s *Server) verifyRoleTemplate(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	bundle, err := readRoleBundle(w, r, u)
	if err != nil {
		return err
	}
	t := bundle.Template
	subject, err := releasegate.Bind(releasegate.Template, t.Role.Name, t.Role.Version, t)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"mode": "verification_only", "manifest": bundle.Manifest, "subject": subject, "activatable": false})
}

func (s *Server) compareRoleTemplate(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	bundle, err := readRoleBundle(w, r, u)
	if err != nil {
		return err
	}
	all := roles.PreviewTemplates()
	i := slices.IndexFunc(all, func(t roles.Template) bool { return t.Role.Name == r.PathValue("name") })
	if i < 0 {
		return httpx.Errf(http.StatusNotFound, "template_not_found", "岗位模板不存在")
	}
	from, to := all[i], bundle.Template
	diff, err := roles.DiffTemplates(from, to)
	if err != nil {
		return httpx.Errf(http.StatusConflict, "template_diff_rejected", "%v", err)
	}
	var current any
	if id := r.URL.Query().Get("bot"); id != "" {
		ctx := r.Context()
		b, err := s.bots.Get(ctx, id)
		if err != nil {
			return err
		}
		if err := s.canSeeBot(ctx, u, b.ID); err != nil {
			return err
		}
		if b.Role != from.Role.Name {
			return httpx.Errf(http.StatusConflict, "template_role_mismatch", "Bot 岗位与模板不匹配")
		}
		period, err := shadowStatus(ctx, s.pool, b.ID)
		if err != nil {
			return err
		}
		if period != nil {
			current = period
		}
	}
	return ok(w, map[string]any{"mode": "preview_only", "from": from.Role.Version, "to": to.Role.Version, "diff": diff, "currentShadow": current, "candidateShadow": "not_started", "activatable": false})
}
