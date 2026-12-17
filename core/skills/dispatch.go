package skills

import (
	"context"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/grants"
)

type Dispatch struct {
	Version    int    `json:"version"`
	RequestKey string `json:"requestKey"`
	Params     Params `json:"params"`
}
type Receipt struct {
	TaskID   string `json:"taskId"`
	Existing bool   `json:"existing"`
}

// Dispatch is blocked for direct ungranted execution under P0 governance.
func (s Service) Dispatch(ctx context.Context, u *bots.User, bot, id string, r Dispatch) (Receipt, error) {
	return Receipt{}, grants.DirectDispatchBlockedError("skills.Dispatch")
}
