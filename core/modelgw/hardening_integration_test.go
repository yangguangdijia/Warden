package modelgw_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/internal/ids"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func testKey(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

func keyedProvider() modelgw.Provider {
	return modelgw.Provider{Name: "keyed", BaseURL: "https://example.com/v1", Model: "m", Tier: "small", APIKey: "sk-very-secret"}
}

func countRows(t *testing.T, pool *pgxpool.Pool, q string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestIntegrationConfigKeyFailClosed(t *testing.T) {
	ctx := context.Background()
	pool := testdb.Open(t)
	t.Setenv(modelgw.ConfigKeyEnv, "")
	g := modelgw.New(pool, nil)
	if _, err := g.UpdateConfig(ctx, []modelgw.Provider{keyedProvider()}); !errors.Is(err, modelgw.ErrConfigKeyRequired) {
		t.Fatalf("keyless save with API key: %v", err)
	}
	if n := countRows(t, pool, `SELECT count(*) FROM model_configs`); n != 0 {
		t.Fatalf("rows persisted: %d", n)
	}
	t.Setenv(modelgw.ConfigKeyEnv, "not-base64!")
	if _, err := g.UpdateConfig(ctx, []modelgw.Provider{keyedProvider()}); !errors.Is(err, modelgw.ErrConfigKeyInvalid) {
		t.Fatalf("invalid key save: %v", err)
	}
	// Env providers carrying keys must not start without encryption either.
	t.Setenv(modelgw.ConfigKeyEnv, "")
	if err := modelgw.New(pool, []modelgw.Provider{keyedProvider()}).VerifyCredentialProtection(ctx); err == nil || !strings.Contains(err.Error(), "WARDEN_MODELS") {
		t.Fatalf("env key without config key: %v", err)
	}
	if err := modelgw.New(pool, nil).VerifyCredentialProtection(ctx); err != nil {
		t.Fatalf("empty keyless deployment: %v", err)
	}

	t.Setenv(modelgw.ConfigKeyEnv, testKey(7))
	if _, err := g.UpdateConfig(ctx, []modelgw.Provider{keyedProvider()}); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, pool, `SELECT count(*) FROM model_configs WHERE providers_json::text LIKE '%sk-very-secret%'`); n != 0 {
		t.Fatal("API key stored in plaintext")
	}
	if err := g.VerifyCredentialProtection(ctx); err != nil {
		t.Fatalf("valid key: %v", err)
	}
	t.Setenv(modelgw.ConfigKeyEnv, "")
	if err := modelgw.New(pool, nil).VerifyCredentialProtection(ctx); err == nil || !strings.Contains(err.Error(), "未设置") {
		t.Fatalf("encrypted rows without key: %v", err)
	}
	t.Setenv(modelgw.ConfigKeyEnv, testKey(8))
	if err := modelgw.New(pool, nil).VerifyCredentialProtection(ctx); err == nil || !strings.Contains(err.Error(), "无法解密") {
		t.Fatalf("wrong key: %v", err)
	}
	t.Setenv(modelgw.ConfigKeyEnv, "short")
	if err := modelgw.New(pool, nil).VerifyCredentialProtection(ctx); !errors.Is(err, modelgw.ErrConfigKeyInvalid) {
		t.Fatalf("malformed key: %v", err)
	}
}

func TestIntegrationLegacyPlaintextReencrypt(t *testing.T) {
	ctx := context.Background()
	pool := testdb.Open(t)
	legacy := `[{"name":"keyed","baseURL":"https://example.com/v1","apiKey":"sk-legacy","model":"m","tier":"small"}]`
	if _, err := pool.Exec(ctx, `INSERT INTO model_configs(providers_json) VALUES($1::jsonb)`, legacy); err != nil {
		t.Fatal(err)
	}
	t.Setenv(modelgw.ConfigKeyEnv, "")
	if _, err := modelgw.ReencryptStoredCredentials(ctx, pool, ""); !errors.Is(err, modelgw.ErrConfigKeyRequired) {
		t.Fatalf("reencrypt without key: %v", err)
	}
	t.Setenv(modelgw.ConfigKeyEnv, testKey(9))
	g := modelgw.New(pool, nil)
	if err := g.VerifyCredentialProtection(ctx); err == nil || !strings.Contains(err.Error(), "reencrypt") {
		t.Fatalf("plaintext rows must block startup: %v", err)
	}
	n, err := modelgw.ReencryptStoredCredentials(ctx, pool, "")
	if err != nil || n != 1 {
		t.Fatalf("reencrypt: %d %v", n, err)
	}
	if n, err = modelgw.ReencryptStoredCredentials(ctx, pool, ""); err != nil || n != 0 {
		t.Fatalf("idempotent reencrypt: %d %v", n, err)
	}
	if countRows(t, pool, `SELECT count(*) FROM model_configs WHERE providers_json::text LIKE '%sk-legacy%'`) != 0 {
		t.Fatal("plaintext remains")
	}
	if countRows(t, pool, `SELECT count(*) FROM audit_log WHERE action='model.config.reencrypt'`) != 1 {
		t.Fatal("reencrypt not audited")
	}
	if err := g.VerifyCredentialProtection(ctx); err != nil {
		t.Fatal(err)
	}
	if err := g.LoadActiveConfig(ctx); err != nil {
		t.Fatal(err)
	}
	if v, ps := g.Config(); !strings.HasPrefix(v, "db-") || len(ps) != 1 || ps[0]["hasApiKey"] != true {
		t.Fatalf("decrypted config: %s %v", v, ps)
	}
}

func expireReservation(t *testing.T, pool *pgxpool.Pool, id string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `UPDATE model_budget_reservations SET created_at=now()-interval '1 hour', expires_at=now()-interval '1 second' WHERE id=$1::uuid`, id); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationReservationTTLReclaim(t *testing.T) {
	ctx := context.Background()
	pool := testdb.Open(t)
	g := modelgw.New(pool, nil)
	if err := g.ReserveBudget(ctx, modelgw.BudgetReservation{ID: ids.UUID(), BotID: "00000000-0000-0000-0000-000000000000", AmountMicro: 1, TTL: time.Second}, 1); err == nil {
		t.Fatal("TTL below schema minimum accepted")
	}
	var bots []string
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("u%d", i)
		owner := testdb.User(t, pool, name, "", nil, charter.Scope{})
		c := testdb.NewCharter("bot-"+name, name, "k8s-troubleshooter", charter.Scope{}, []string{"k8s.read.*"})
		bots = append(bots, testdb.Bot(t, pool, testdb.BotSpec{Name: "bot-" + name, Role: "k8s-troubleshooter", OwnerID: owner, Charter: c}))
	}
	var expired []string
	for _, bot := range bots {
		for j := 0; j < 2; j++ {
			id := ids.UUID()
			if err := g.ReserveBudget(ctx, modelgw.BudgetReservation{ID: id, BotID: bot, AmountMicro: 1_000_000, TTL: modelgw.MinReservationTTL}, 10); err != nil {
				t.Fatal(err)
			}
			expired = append(expired, id)
		}
	}
	live := ids.UUID()
	if err := g.ReserveBudget(ctx, modelgw.BudgetReservation{ID: live, BotID: bots[1], AmountMicro: 500_000}, 10); err != nil {
		t.Fatal(err)
	}
	for _, id := range expired {
		expireReservation(t, pool, id)
	}
	// A reservation stranded in a previous month must be reclaimed too.
	if _, err := pool.Exec(ctx, `INSERT INTO model_budgets(bot_id,month,limit_cny,reserved_cny) VALUES($1::uuid,(date_trunc('month',now())-interval '1 month')::date,10,2)`, bots[0]); err != nil {
		t.Fatal(err)
	}
	old := ids.UUID()
	if _, err := pool.Exec(ctx, `INSERT INTO model_budget_reservations(id,bot_id,month,reserved_cny,created_at,expires_at) VALUES($1::uuid,$2::uuid,(date_trunc('month',now())-interval '1 month')::date,2,now()-interval '1 hour',now()-interval '1 minute')`, old, bots[0]); err != nil {
		t.Fatal(err)
	}
	expired = append(expired, old)
	// Concurrent sweepers (as from several core instances) must reclaim each reservation exactly once.
	var wg sync.WaitGroup
	var mu sync.Mutex
	total := 0
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			other := modelgw.New(pool, nil)
			n, err := other.ReclaimExpiredReservations(ctx, 10)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			total += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	if n, err := g.ReclaimExpiredReservations(ctx, 10); err != nil {
		t.Fatal(err)
	} else {
		total += n
	}
	if total != len(expired) {
		t.Fatalf("reclaimed %d, want %d", total, len(expired))
	}
	if n := countRows(t, pool, `SELECT count(*) FROM audit_log WHERE action='model.budget.reservation.expire'`); n != len(expired) {
		t.Fatalf("audit entries %d, want %d", n, len(expired))
	}
	if n := countRows(t, pool, `SELECT count(*) FROM model_budget_reservations WHERE status='released' AND reason='expired'`); n != len(expired) {
		t.Fatalf("released %d", n)
	}
	if n := countRows(t, pool, `SELECT count(*) FROM model_budget_reservations WHERE id=$1::uuid AND status='reserved'`, live); n != 1 {
		t.Fatal("live reservation reclaimed")
	}
	var reserved float64
	if err := pool.QueryRow(ctx, `SELECT sum(reserved_cny)::float8 FROM model_budgets`).Scan(&reserved); err != nil || reserved != 0.5 {
		t.Fatalf("outstanding reserved=%v err=%v", reserved, err)
	}
	// A worker settling after expiry is still charged once, without touching reserved budget.
	if err := g.SettleBudget(ctx, expired[0], modelgw.BudgetSettlement{OK: true, CostMicro: 300_000}); err != nil {
		t.Fatal(err)
	}
	if err := g.SettleBudget(ctx, expired[0], modelgw.BudgetSettlement{OK: true, CostMicro: 300_000}); err != nil {
		t.Fatalf("idempotent late settle: %v", err)
	}
	var spent float64
	if err := pool.QueryRow(ctx, `SELECT spent_cny::float8 FROM model_budgets WHERE bot_id=$1::uuid AND month=date_trunc('month',now())::date`, bots[0]).Scan(&spent); err != nil || spent != 0.3 {
		t.Fatalf("late spend=%v err=%v", spent, err)
	}
	if n := countRows(t, pool, `SELECT count(*) FROM usage_ledger WHERE bot_id=$1::uuid`, bots[0]); n != 1 {
		t.Fatalf("ledger rows %d", n)
	}
	// Lazy reclaim on the next reservation also releases and audits.
	stale := ids.UUID()
	if err := g.ReserveBudget(ctx, modelgw.BudgetReservation{ID: stale, BotID: bots[2], AmountMicro: 9_000_000}, 10); err != nil {
		t.Fatal(err)
	}
	expireReservation(t, pool, stale)
	if err := g.ReserveBudget(ctx, modelgw.BudgetReservation{ID: ids.UUID(), BotID: bots[2], AmountMicro: 9_000_000}, 10); err != nil {
		t.Fatalf("expired reservation still held budget: %v", err)
	}
	if n := countRows(t, pool, `SELECT count(*) FROM audit_log WHERE action='model.budget.reservation.expire' AND target=$1`, "model:reservation:"+stale); n != 1 {
		t.Fatal("lazy reclaim not audited")
	}
}

func TestIntegrationConfigPropagatesAcrossInstances(t *testing.T) {
	ctx := context.Background()
	pool := testdb.Open(t)
	t.Setenv(modelgw.ConfigKeyEnv, testKey(5))
	a := modelgw.New(pool, nil)
	b := modelgw.New(pool, nil)
	if changed, err := b.RefreshConfig(ctx); err != nil || changed {
		t.Fatalf("empty refresh: %v %v", changed, err)
	}
	v1, err := a.UpdateConfig(ctx, []modelgw.Provider{keyedProvider()})
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := b.RefreshConfig(ctx); err != nil || !changed {
		t.Fatalf("refresh: %v %v", changed, err)
	}
	if got, _ := b.Config(); got != v1 {
		t.Fatalf("b=%s want %s", got, v1)
	}
	if changed, err := b.RefreshConfig(ctx); err != nil || changed {
		t.Fatalf("no-op refresh: %v %v", changed, err)
	}
	watchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go b.WatchConfig(watchCtx, 50*time.Millisecond)
	p := keyedProvider()
	p.Model = "m2"
	v2, err := a.UpdateConfig(ctx, []modelgw.Provider{p})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if got, ps := b.Config(); got == v2 && ps[0]["model"] == "m2" {
			break
		}
		if time.Now().After(deadline) {
			got, _ := b.Config()
			t.Fatalf("instance b still on %s, want %s", got, v2)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// An older reload never rolls a newer in-memory version back.
	if err := a.LoadActiveConfig(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := a.Config(); got != v2 {
		t.Fatalf("a=%s", got)
	}
}

// Saving a provider without apiKey keeps the stored key only when name, protocol and
// base URL are unchanged; ollama never inherits one.
func TestIntegrationConfigKeyReuseRule(t *testing.T) {
	ctx := context.Background()
	pool := testdb.Open(t)
	t.Setenv(modelgw.ConfigKeyEnv, testKey(7))
	g := modelgw.New(pool, nil)
	if _, err := g.UpdateConfig(ctx, []modelgw.Provider{keyedProvider()}); err != nil {
		t.Fatal(err)
	}
	keep := keyedProvider()
	keep.APIKey = ""
	keep.BaseURL += "/"
	if _, err := g.UpdateConfig(ctx, []modelgw.Provider{keep}); err != nil {
		t.Fatal(err)
	}
	if p, _ := g.StoredProvider("keyed"); p.APIKey != "sk-very-secret" {
		t.Fatal("same protocol and baseURL must keep the saved key")
	}
	moved := keep
	moved.BaseURL = "https://elsewhere.example.com/v1"
	if _, err := g.UpdateConfig(ctx, []modelgw.Provider{moved}); err != nil {
		t.Fatal(err)
	}
	if p, _ := g.StoredProvider("keyed"); p.APIKey != "" {
		t.Fatal("a new baseURL must not inherit the saved key")
	}
	if _, err := g.UpdateConfig(ctx, []modelgw.Provider{keyedProvider()}); err != nil {
		t.Fatal(err)
	}
	ollama := keyedProvider()
	ollama.APIKey = ""
	ollama.Protocol = modelgw.ProtocolOllama
	if _, err := g.UpdateConfig(ctx, []modelgw.Provider{ollama}); err != nil {
		t.Fatal(err)
	}
	if p, _ := g.StoredProvider("keyed"); p.APIKey != "" {
		t.Fatal("ollama must not inherit a saved key")
	}
}

// A keyless local openai endpoint saved without the explicit keep flag drops
// the saved key; with the flag it keeps it.
func TestIntegrationConfigExplicitKeep(t *testing.T) {
	ctx := context.Background()
	pool := testdb.Open(t)
	t.Setenv(modelgw.ConfigKeyEnv, testKey(8))
	g := modelgw.New(pool, nil)
	local := modelgw.Provider{Name: "vllm", Protocol: modelgw.ProtocolOpenAI, BaseURL: "http://127.0.0.1:8000/v1", Model: "m", Tier: "small", APIKey: "local-token"}
	if _, err := g.UpdateConfigAudited(ctx, []modelgw.Provider{local}, "alice"); err != nil {
		t.Fatal(err)
	}
	empty := local
	empty.APIKey = ""
	if _, err := g.UpdateConfigExplicit(ctx, []modelgw.Provider{empty}, []bool{true}, "alice"); err != nil {
		t.Fatal(err)
	}
	if p, _ := g.StoredProvider("vllm"); p.APIKey != "local-token" {
		t.Fatal("keep=true must keep the saved key")
	}
	if _, err := g.UpdateConfigExplicit(ctx, []modelgw.Provider{empty}, []bool{false}, "alice"); err != nil {
		t.Fatal(err)
	}
	if p, _ := g.StoredProvider("vllm"); p.APIKey != "" {
		t.Fatal("keep=false must clear the saved key instead of inheriting it")
	}
	if _, err := g.UpdateConfigExplicit(ctx, []modelgw.Provider{empty}, nil, "alice"); err == nil {
		t.Fatal("mismatched keep flags must be rejected")
	}
}
