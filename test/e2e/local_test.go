//go:build e2e

package e2e

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/api"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/internal/testdb"
	"github.com/yangguangdijia/warden/web"
)

// TestLocalOperatorFlow uses the production router with real sessions, approvals and
// PostgreSQL. Workers are deliberately not started: this verifies the control plane,
// not execution of a Kubernetes change or isolation of a Docker sandbox.
func TestLocalOperatorFlow(t *testing.T) {
	pool := testdb.Open(t)
	srv := api.New(pool, modelgw.New(pool, nil), nil, web.FS(), false).WithExecutionGate(grants.NewGate(true))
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
	t.Run("DirectMissionRequiresAuthorization", func(t *testing.T) {
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		c := apiClient{endpoint.URL, &http.Client{Jar: jar, Timeout: 12 * time.Second}}
		c.call(t, "POST", "/api/login", object{"username": "p1-owner", "password": os.Getenv("WARDEN_E2E_APPLICANT_PASSWORD")}, "", http.StatusOK, nil)
		for _, relay := range []bool{false, true} {
			var result struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			c.call(t, "POST", "/api/missions", object{"input": "只读检查 order 命名空间 Pod 状态", "tasks": []object{{"bot": "p1-bot"}, {"bot": "p1-bot"}}, "relay": relay}, "", http.StatusConflict, &result)
			if result.Error.Code != "direct_dispatch_blocked" {
				t.Fatalf("relay=%v: unexpected error code %q", relay, result.Error.Code)
			}
		}
		var count int
		if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM tasks`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("ungranted mission created %d tasks", count)
		}
	})
	t.Run("HTTP", TestOperatorFlow)
}
