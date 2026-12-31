package externaltools

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/policy"
)

var targetValue = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_./:-]{0,127}$`)

// TargetMap maps known scope dimensions to top-level string parameters. All
// parameters must be mapped so they cannot represent an unreviewed target.
type TargetMap struct {
	Cluster   string
	Namespace string
	Repo      string
}

// Approval comes from a trusted in-process administrator decision, never from
// server-provided annotations, a model, or a deserialized request body.
type Approval struct {
	ActorID          string
	Administrator    bool
	ExpectedVersion  string
	ExpectedDigest   string
	ExpectedRevision uint64
	Risk             string
	ReadOnly         bool
	Targets          TargetMap
	AllowedTargets   []policy.Target
}

type previewApproval struct {
	targets TargetMap
	allowed []policy.Target
}

func (c *Catalog) ApprovePreview(name string, a Approval) error {
	if !a.Administrator || strings.TrimSpace(a.ActorID) == "" {
		return errors.New("administrator approval required")
	}
	if !a.ReadOnly || a.Risk != policy.RiskRead {
		return errors.New("only explicitly classified read-only tools can be previewed")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.entries[name]
	if !ok || r.entry.Version != a.ExpectedVersion || r.entry.MetadataDigest != a.ExpectedDigest || r.entry.Revision != a.ExpectedRevision {
		return errors.New("tool metadata changed; re-review required")
	}
	if r.entry.Restricted {
		return errors.New("tool is restricted from offline approval")
	}
	if err := validateTargets(r.shape, a.Targets, a.AllowedTargets); err != nil {
		return err
	}
	c.next++
	r.entry.Revision = c.next
	r.entry.ApprovedForPreview = true
	r.approval = &previewApproval{targets: a.Targets, allowed: slices.Clone(a.AllowedTargets)}
	c.entries[name] = r
	return nil
}

// RevokePreview checks the reviewed revision so stale administration cannot
// silently replace a later decision.
func (c *Catalog) RevokePreview(name string, administrator bool, revision uint64) error {
	if !administrator {
		return errors.New("administrator approval required")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.entries[name]
	if !ok || r.entry.Revision != revision {
		return errors.New("tool metadata changed; re-review required")
	}
	c.next++
	r.entry.Revision = c.next
	r.entry.ApprovedForPreview = false
	r.approval = nil
	c.entries[name] = r
	return nil
}

func validateTargets(shape schema, m TargetMap, allowed []policy.Target) error {
	if (m.Cluster == "") != (m.Namespace == "") || (m.Cluster == "") == (m.Repo == "") || len(allowed) == 0 || len(allowed) > 128 {
		return errors.New("expected a cluster/namespace pair or a repo mapping and a finite target allowlist")
	}
	seen := map[string]bool{}
	for _, arg := range []string{m.Cluster, m.Namespace, m.Repo} {
		if arg == "" {
			continue
		}
		if seen[arg] || !slices.Contains(shape.Required, arg) {
			return errors.New("targets must map to distinct required parameters")
		}
		seen[arg] = true
	}
	if len(seen) != len(shape.Properties) {
		return errors.New("unmapped parameters are not permitted")
	}
	for _, target := range allowed {
		if !matchesMapping(m, target) {
			return errors.New("administrator target does not match mapping")
		}
	}
	return nil
}

func matchesMapping(m TargetMap, t policy.Target) bool {
	if t.Prod {
		return false
	}
	for _, pair := range [][2]string{{m.Cluster, t.Cluster}, {m.Namespace, t.Namespace}, {m.Repo, t.Repo}} {
		if pair[0] == "" {
			if pair[1] != "" {
				return false
			}
			continue
		}
		if !targetValue.MatchString(pair[1]) || strings.Contains(pair[1], "//") || slices.Contains(strings.Split(pair[1], "/"), "..") {
			return false
		}
	}
	return true
}

// PlanIdentity is a trusted reference to an already reviewed plan, not an
// approval request. The caller must supply the actual reviewed digest.
type PlanIdentity struct {
	ID       string `json:"id"`
	Revision int    `json:"revision"`
	Digest   string `json:"digest"`
}

// Binding holds the exact immutable catalog generation, plan identity and
// target tuple. It must be kept as trusted plan metadata, not accepted from a
// model or an external server.
type Binding struct {
	epoch    string
	tool     string
	version  string
	digest   string
	revision uint64
	plan     PlanIdentity
	target   policy.Target
}

type Assessment struct {
	EligibleForPreview bool   `json:"eligibleForPreview"`
	Code               string `json:"code"`
}

func (c *Catalog) BindPlan(name string, plan PlanIdentity, args map[string]string) (Binding, error) {
	if plan.ID == "" || plan.Revision <= 0 || plan.Digest == "" {
		return Binding{}, errors.New("missing reviewed plan identity")
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	r, ok := c.entries[name]
	if !ok || !r.entry.ApprovedForPreview || r.approval == nil {
		return Binding{}, errors.New("tool is disabled for preview")
	}
	target, ok := approvedTarget(r, args)
	if !ok {
		return Binding{}, errors.New("target is not approved for preview")
	}
	return Binding{epoch: c.epoch, tool: name, version: r.entry.Version, digest: r.entry.MetadataDigest, revision: r.entry.Revision, plan: plan, target: target}, nil
}

func approvedTarget(r record, args map[string]string) (policy.Target, bool) {
	m := r.approval.targets
	if len(args) != len(r.shape.Properties) {
		return policy.Target{}, false
	}
	for k := range args {
		if _, ok := r.shape.Properties[k]; !ok {
			return policy.Target{}, false
		}
	}
	t := policy.Target{Cluster: args[m.Cluster], Namespace: args[m.Namespace], Repo: args[m.Repo]}
	return t, matchesMapping(m, t) && slices.Contains(r.approval.allowed, t)
}

// CheckPlan intersects the trusted plan binding with current catalog approval,
// Charter and ExecutionGrant. Its result is only metadata preview eligibility.
// It neither consumes a grant nor accepts a transport or an invocation callback.
func (c *Catalog) CheckPlan(b Binding, plan PlanIdentity, args map[string]string, ch *charter.Charter, gate *grants.Gate, grant *grants.ExecutionGrant, req grants.AuthorizeRequest, estopReason string) Assessment {
	deny := func(code string) Assessment { return Assessment{Code: code} }
	c.mu.RLock()
	defer c.mu.RUnlock()
	r, ok := c.entries[b.tool]
	if c.epoch == "" || b.epoch != c.epoch || !ok || b.revision != r.entry.Revision || b.version != r.entry.Version || b.digest != r.entry.MetadataDigest {
		return deny("tool_version_changed")
	}
	if !r.entry.ApprovedForPreview || r.approval == nil || r.entry.Restricted {
		return deny("tool_disabled")
	}
	if plan != b.plan || grant == nil || grant.PlanID != b.plan.ID || grant.Revision != b.plan.Revision || grant.Digest != b.plan.Digest {
		return deny("plan_mismatch")
	}
	target, ok := approvedTarget(r, args)
	if !ok || target != b.target {
		return deny("target_mismatch")
	}
	if ch == nil || !ch.ToolAllowed(b.tool) || !slices.Contains(grant.StepAllowlist, b.tool) {
		return deny("tool_not_granted")
	}
	if err := grants.CheckTargetScope(ch.Spec.Scope, target); err != nil {
		return deny("charter_scope_denied")
	}
	if gate == nil || req.GrantID == "" || req.TaskID == "" || req.BotID == "" || req.BotVersion <= 0 || req.RequestedBy == "" {
		return deny("missing_execution_context")
	}
	req.Tool = policy.Tool{Name: b.tool, Risk: policy.RiskRead}
	req.Target = target
	req.ExpectedDigest = plan.Digest
	req.Consume = false
	req.InvocationID = ""
	if req.Now.IsZero() {
		req.Now = time.Now().UTC()
	}
	result := grants.Evaluate(gate, grant, req, estopReason)
	if !result.Allowed {
		return deny(result.Code)
	}
	return Assessment{EligibleForPreview: true, Code: "eligible_metadata_only"}
}
