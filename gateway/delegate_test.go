package gateway

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/yangguangdijia/warden/internal/httpx"
)

func TestDelegateDirectDispatchBlocked(t *testing.T) {
	g := &Gateway{}
	result, err := g.delegate(context.Background(), nil, nil)
	var he *httpx.Error
	if result != nil || !errors.As(err, &he) || he.Status != http.StatusConflict || he.Code != "direct_dispatch_blocked" {
		t.Fatalf("delegate: result=%v err=%v", result, err)
	}
}
