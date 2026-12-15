package gateway

import (
	"testing"

	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/policy"
)

// The grant default for maxExecutions classifies allowlist entries by name; keep that list
// in step with the risk the gateway actually registers for each built-in tool.
func TestReadOnlyStepNamesMatchCatalog(t *testing.T) {
	g, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, info := range g.Catalog() {
		want := info.Risk == policy.RiskRead
		if got := grants.IsReadOnlyStepName(info.Name); got != want {
			t.Errorf("tool %s risk=%s: grants.IsReadOnlyStepName=%v, want %v", info.Name, info.Risk, got, want)
		}
	}
	if !grants.IsReadOnlyStepName("bot.delegate") {
		t.Error("bot.delegate is read-risk")
	}
}
