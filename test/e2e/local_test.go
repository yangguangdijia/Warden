//go:build e2e

package e2e

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http/httptest"
	"testing"

	"github.com/yangguangdijia/warden/core/api"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/internal/testdb"
	"github.com/yangguangdijia/warden/web"
)

// TestLocalOperatorFlow uses the production router with real sessions, approvals and
// PostgreSQL. Workers are deliberately not started: this verifies the control plane,
// not execution of a Kubernetes change or isolation of a Docker sandbox.
func TestLocalOperatorFlow(t *testing.T) {
	pool := testdb.Open(t)
	srv := api.New(pool, modelgw.New(pool, nil), nil, web.FS(), false)
	endpoint := httptest.NewServer(srv.Handler())
	t.Cleanup(endpoint.Close)
	t.Setenv("WARDEN_E2E_CORE", endpoint.URL)
	scopes := map[string][]string{"clusters": {"lab"}, "namespaces": {"order"}}
	for _, account := range []struct {
		key, name string
		roles     []string
	}{{"APPLICANT", "p1-owner", []string{}}, {"ADMIN", "p1-admin", []string{"admin"}}} {
		var b [24]byte
		if _, err := rand.Read(b[:]); err != nil {
			t.Fatal(err)
		}
		pass := hex.EncodeToString(b[:])
		if err := api.CreateUser(context.Background(), srv, account.name, account.name, pass, "qa", account.roles, scopes); err != nil {
			t.Fatal(err)
		}
		t.Setenv("WARDEN_E2E_"+account.key+"_USER", account.name)
		t.Setenv("WARDEN_E2E_"+account.key+"_PASSWORD", pass)
	}
	t.Run("HTTP", TestOperatorFlow)
}
