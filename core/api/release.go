package api

import (
	"errors"

	"github.com/yangguangdijia/warden/core/releasegate"
)

func releaseDenial(err error) *releasegate.Blocked {
	var blocked *releasegate.Blocked
	if errors.As(err, &blocked) {
		return blocked
	}
	return nil
}
