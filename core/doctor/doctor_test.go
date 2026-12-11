package doctor

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/internal/audit"
)

type fakeDB struct {
	ping       error
	version    error
	migrations []string
	audit      audit.Result
	auditErr   error
}

func (d fakeDB) Ping(context.Context) error                        { return d.ping }
func (d fakeDB) Version(context.Context) (string, error)           { return "17.2", d.version }
func (d fakeDB) Migrations(context.Context) ([]string, error)      { return d.migrations, nil }
func (d fakeDB) VerifyAudit(context.Context) (audit.Result, error) { return d.audit, d.auditErr }
func TestRun(t *testing.T) {
	db := fakeDB{migrations: []string{"001.sql"}, audit: audit.Result{OK: true, Count: 3}}
	o := Options{DB: db, ExpectedMigrations: []string{"001.sql"}, BrokerKey: "0123456789abcdefghijklmnopqrstuv", DockerSocket: "/test.sock", DockerProbe: func(context.Context, string) error { return nil }}
	r := Run(context.Background(), o)
	if len(r.Checks) != 7 {
		t.Fatalf("checks: %+v", r)
	}
	for _, i := range []int{0, 1, 2, 3, 4} {
		if r.Checks[i].Status != OK {
			t.Fatalf("check: %+v", r.Checks[i])
		}
	}
	if r.Checks[5].Status != Warning || r.Checks[6].Status != Skipped {
		t.Fatal(r)
	}
	o.ExpectedMigrations = []string{"002.sql"}
	o.BrokerKey = "short"
	o.DB = fakeDB{migrations: []string{"001.sql"}, audit: audit.Result{BrokeAt: 2}}
	r = Run(context.Background(), o)
	for _, i := range []int{1, 2, 3} {
		if r.Checks[i].Status != Failed {
			t.Fatal(r.Checks[i])
		}
	}
	o.DB = fakeDB{ping: errors.New("secret")}
	r = Run(context.Background(), o)
	if r.Checks[0].Status != Failed || r.Checks[1].Status != Skipped || r.Checks[2].Status != Skipped {
		t.Fatal(r)
	}
	if strings.Contains(r.Checks[0].Summary, "secret") {
		t.Fatal(r)
	}
}
func TestModelAndIMProbes(t *testing.T) {
	calls := 0
	o := Options{Models: `[{"baseURL":"https://example.invalid","model":"m","tier":"small","apiKey":"secret"}]`, ModelProbe: func(context.Context, modelgw.Provider) error { calls++; return errors.New("secret") }, DockerProbe: func(context.Context, string) error { return nil }, IMProbe: func(context.Context) (bool, error) { return false, nil }}
	r := Run(context.Background(), o)
	if calls != 0 || r.Checks[5].Status != OK || r.Checks[6].Status != Failed {
		t.Fatal(r, calls)
	}
	o.ProbeModels = true
	r = Run(context.Background(), o)
	if calls != 1 || r.Checks[5].Status != Failed || strings.Contains(r.Checks[5].Summary, "secret") {
		t.Fatal(r, calls)
	}
	o.Models = "not-json secret"
	r = Run(context.Background(), o)
	if r.Checks[5].Status != Failed || strings.Contains(r.Checks[5].Summary, "secret") {
		t.Fatal(r)
	}
}

func TestContractAndWeakKeys(t *testing.T) {
	for _, key := range []string{strings.Repeat("a", 32), strings.Repeat("abcd", 8), "short"} {
		r := Run(context.Background(), Options{BrokerKey: key})
		if r.Checks[3].Status != Failed {
			t.Fatalf("weak key accepted: %+v", r.Checks[3])
		}
	}
	r := Run(context.Background(), Options{})
	names := []string{"database", "migrations", "audit_chain", "broker_key", "docker_socket", "model_gateway", "im_channel"}
	for i, name := range names {
		if r.Checks[i].Name != name {
			t.Fatalf("name %d: %+v", i, r.Checks[i])
		}
	}
	if r.Checks[4].Status != Warning || r.Checks[6].Status != Skipped {
		t.Fatal(r)
	}
	if string(OK) != "ok" || string(Warning) != "warn" || string(Failed) != "fail" || string(Skipped) != "skip" {
		t.Fatal("incorrect status encoding")
	}
}
