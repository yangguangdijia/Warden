// gateway/delegate.go
package gateway

import (
	"context"

	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/policy"
)

// MaxMissionTasks bounds a mission including delegated tasks (B6).
const MaxMissionTasks = 16

const safeParam = `{"type":"string","pattern":"^[A-Za-z0-9._:/-]{1,63}$"}`

func delegateTool() *Tool {
	return &Tool{
		Name: "bot.delegate", Risk: policy.RiskRead,
		Description: "把后续工作移交给 Charter 中登记的协作 Bot；被委派任务的权限不超过委派方，且不能再委派",
		Schema: `{"type":"object","additionalProperties":false,"required":["bot"],"properties":{
			"bot":{"type":"string","pattern":"^[a-z][a-z0-9-]{2,40}$"},
			"note":{"type":"string","maxLength":2000},
			"params":{"type":"object","additionalProperties":false,"properties":{
				"cluster":` + safeParam + `,"namespace":` + safeParam + `,"deployment":` + safeParam + `,"pod":` + safeParam + `,
				"repo":{"type":"string","pattern":"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"},
				"ref":{"type":"string","pattern":"^[A-Za-z0-9._/-]{1,63}$"},
				"pr":{"type":"integer","minimum":1}}}}}`,
		Target: func(Args) policy.Target { return policy.Target{} },
		Run:    func(e *Env, a Args, _ *Plan) (any, error) { return e.g.delegate(e.Ctx, e.task, a) },
	}
}

// delegate creates a follow-up task for a registered collaborator (spec section 7.2).
// The child keeps the requester's trusted instruction; the note and params are untrusted
// references. Its trust and scope never exceed the delegating task's.
func (g *Gateway) delegate(ctx context.Context, t *taskCtx, a Args) (any, error) {
	// P0 bypass closure: direct child-task creation without an approved plan and ExecutionGrant is blocked.
	return nil, grants.DirectDispatchBlockedError("bot.delegate")
}
