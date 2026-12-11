package tasks

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

func TestInsertRequiresValidGrantID(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name    string
		grantID string
	}{
		{name: "empty grant id", grantID: ""},
		{name: "non-uuid grant id", grantID: "not-a-uuid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, err := Insert(ctx, nil, Spec{
				BotID:       ids.UUID(),
				RequestedBy: ids.UUID(),
				Source:      "plan",
				Input:       "inspect cluster",
				GrantID:     tc.grantID,
			})
			if id != "" {
				t.Fatalf("expected empty task id, got %q", id)
			}
			var he *httpx.Error
			if !errors.As(err, &he) || he.Status != http.StatusConflict || he.Code != "execution_grant_required" {
				t.Fatalf("expected 409 execution_grant_required, got %v", err)
			}
		})
	}
}

func TestInsertRequiresTransactionWhenGrantIDValid(t *testing.T) {
	_, err := Insert(context.Background(), nil, Spec{
		BotID:       ids.UUID(),
		RequestedBy: ids.UUID(),
		Source:      "plan",
		Input:       "inspect cluster",
		GrantID:     ids.UUID(),
	})
	var he *httpx.Error
	if !errors.As(err, &he) || he.Code != "tx_required" {
		t.Fatalf("expected tx_required when tx is nil, got %v", err)
	}
}
