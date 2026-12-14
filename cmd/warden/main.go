// Command warden runs every Warden service: core, gateway, broker, sandboxd, and admin CLIs.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/broker"
	"github.com/yangguangdijia/warden/core/api"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/harness"
	"github.com/yangguangdijia/warden/core/memory"
	"github.com/yangguangdijia/warden/core/missions"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/core/roles"
	"github.com/yangguangdijia/warden/core/schedules"
	"github.com/yangguangdijia/warden/gateway"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/sandboxd"
	"github.com/yangguangdijia/warden/web"
)

const usage = `用法: warden <命令> [参数]

服务:
  core        Web 工作台/管理端、REST API、MCP、任务 Harness、模型网关 (:8080)
  gateway     工具网关 (:8081)
  broker      凭据代理 (:8082)
  sandboxd    S1 沙箱守护进程 (:8083)
  lab         演示用的模拟 K8s + Prometheus (:9090)

管理:
  migrate                          执行数据库迁移并同步角色模板
  doctor [-json] [-probe-models]  只读环境体检
  support-bundle [-out path.tar.gz] [-audit-limit 200]  生成脱敏诊断包
  user add -username u -password p [-display 名] [-team t] [-roles admin,security] [-scopes '{"clusters":["*"],...}']
  token -username u [-name n] [-days 90]     为 MCP/自动化客户端签发 API 令牌
  connection add -name n -kind k8s|prometheus|git -endpoint URL [-secret-env VAR] [-config '{...}']
`

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func must(k string) string {
	v := os.Getenv(k)
	if v == "" {
		fmt.Fprintf(os.Stderr, "缺少环境变量 %s\n", k)
		os.Exit(2)
	}
	return v
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var err error
	switch os.Args[1] {
	case "core":
		err = runCore(ctx)
	case "gateway":
		err = runGateway(ctx)
	case "broker":
		err = runBroker(ctx)
	case "sandboxd":
		err = runSandboxd(ctx)
	case "lab":
		err = runLab(ctx, env("WARDEN_LAB_ADDR", ":9090"))
	case "doctor":
		err = runDoctor(ctx, os.Args[2:], os.Stdout)
	case "support-bundle":
		err = runSupportBundle(ctx, os.Args[2:], os.Stdout)
	case "migrate":
		_, err = openDB(ctx, true)
	case "user":
		err = runUser(ctx, os.Args[2:])
	case "token":
		err = runToken(ctx, os.Args[2:])
	case "connection":
		err = runConnection(ctx, os.Args[2:])
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
	if err != nil && ctx.Err() == nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func openDB(ctx context.Context, migrate bool) (*pgxpool.Pool, error) {
	pool, err := db.Open(ctx, must("WARDEN_DATABASE_URL"))
	if err != nil {
		return nil, err
	}
	if migrate {
		if err := db.Migrate(ctx, pool); err != nil {
			return nil, err
		}
		list, err := roles.LoadDir(env("WARDEN_ROLES_DIR", "roles"))
		if err != nil {
			return nil, err
		}
		if err := roles.Sync(ctx, pool, list); err != nil {
			return nil, err
		}
		slog.Info("database migrated", "roles", len(list))
	}
	return pool, nil
}

func runCore(ctx context.Context) error {
	config, err := loadIMConfig(os.Getenv)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pool, err := openDB(ctx, true)
	if err != nil {
		return err
	}
	providers, err := modelgw.ParseProviders(os.Getenv("WARDEN_MODELS"))
	if err != nil {
		return err
	}
	models := modelgw.New(pool, providers)
	if err := models.LoadActiveConfig(ctx); err != nil {
		return fmt.Errorf("load model config: %w", err)
	}
	if models.Offline() {
		slog.Warn("WARDEN_MODELS 未配置，使用内置离线确定性模型")
	}
	execGate := grants.GateFromEnv()
	slog.Info("execution grant gate", "enabled", execGate.Enabled())
	gw := httpx.NewClient(env("WARDEN_GATEWAY_URL", "http://localhost:8081"), must("WARDEN_GATEWAY_TOKEN"), 15*time.Minute)
	workers := 2
	fmt.Sscan(env("WARDEN_WORKERS", "2"), &workers)
	for i := 0; i < workers; i++ {
		go harness.New(pool, models, gw).WithGate(execGate).Run(ctx)
	}
	go (&missions.Service{Pool: pool}).Run(ctx, 2*time.Second)
	go (schedules.Service{Pool: pool}).Run(ctx)
	srv := api.New(pool, models, gw, web.FS(), env("WARDEN_SECURE_COOKIE", "false") == "true").WithExecutionGate(execGate)
	if mem0URL := os.Getenv("WARDEN_MEM0_URL"); mem0URL != "" {
		timeout := 3 * time.Second
		if value := os.Getenv("WARDEN_MEM0_TIMEOUT"); value != "" {
			var err error
			timeout, err = time.ParseDuration(value)
			if err != nil || timeout <= 0 {
				return fmt.Errorf("invalid WARDEN_MEM0_TIMEOUT")
			}
		}
		adapter, err := memory.NewMem0Adapter(memory.Mem0Config{URL: mem0URL, Token: os.Getenv("WARDEN_MEM0_TOKEN"), Timeout: timeout, AllowRemote: true, TopK: 500}, memory.Service{Pool: pool})
		if err != nil {
			return fmt.Errorf("invalid Mem0 configuration: %w", err)
		}
		srv.SetMemoryRecall(func(ctx context.Context, scope memory.Scope, query string, limit int) ([]memory.Memory, bool, string, error) {
			items, err := adapter.Search(ctx, scope, query)
			if err != nil {
				var degraded *memory.Mem0DegradedError
				if errors.As(err, &degraded) {
					slog.Warn("mem0 recall disabled", "reason", degraded.Reason)
					return []memory.Memory{}, true, degraded.Reason, nil
				}
				return nil, false, "", err
			}
			if len(items) > limit {
				items = items[:limit]
			}
			return items, false, "", nil
		})
	}
	addr := env("WARDEN_CORE_ADDR", ":8080")
	slog.Info("warden core listening", "addr", addr)
	if !config.enabled {
		return httpx.Serve(ctx, addr, srv.Handler())
	}
	return serveWithIM(ctx, cancel, pool, config, func(ctx context.Context) error {
		return httpx.Serve(ctx, addr, srv.Handler())
	})
}

func runGateway(ctx context.Context) error {
	pool, err := openDB(ctx, false)
	if err != nil {
		return err
	}
	execGate := grants.GateFromEnv()
	slog.Info("gateway execution grant gate", "enabled", execGate.Enabled())
	g, err := gateway.New(pool, gateway.Config{
		Broker:     httpx.NewClient(env("WARDEN_BROKER_URL", "http://localhost:8082"), must("WARDEN_BROKER_TOKEN"), 5*time.Minute),
		Sandbox:    sandboxd.NewProvider(httpx.NewClient(env("WARDEN_SANDBOXD_URL", "http://localhost:8083"), must("WARDEN_SANDBOXD_TOKEN"), 20*time.Minute)),
		MaxSandbox: 1,
		Gate:       execGate,
	})
	if err != nil {
		return err
	}
	addr := env("WARDEN_GATEWAY_ADDR", ":8081")
	slog.Info("warden gateway listening", "addr", addr, "tools", len(g.Catalog()))
	return httpx.Serve(ctx, addr, httpx.RequireToken(must("WARDEN_GATEWAY_TOKEN"), g.Handler()))
}

func runBroker(ctx context.Context) error {
	pool, err := openDB(ctx, false)
	if err != nil {
		return err
	}
	b, err := broker.New(pool, must("WARDEN_BROKER_KEY"))
	if err != nil {
		return err
	}
	addr := env("WARDEN_BROKER_ADDR", ":8082")
	slog.Info("warden broker listening", "addr", addr)
	return httpx.Serve(ctx, addr, httpx.RequireToken(must("WARDEN_BROKER_TOKEN"), b.Handler()))
}

func runSandboxd(ctx context.Context) error {
	dbPool, err := openDB(ctx, false)
	if err != nil {
		return err
	}
	defer dbPool.Close()
	pool := 1
	fmt.Sscan(env("WARDEN_SANDBOX_POOL", "1"), &pool)
	s := sandboxd.New(sandboxd.Config{
		DB:           dbPool,
		DockerSocket: env("WARDEN_DOCKER_SOCKET", "/var/run/docker.sock"),
		Images:       strings.Split(env("WARDEN_SANDBOX_IMAGES", "warden/sandbox-ops:m0,warden/sandbox-dev:m0"), ","),
		PoolSize:     pool,
		LockPath:     os.Getenv("WARDEN_SANDBOX_LOCK_PATH"),
	})
	if err := s.Start(ctx); err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); s.Run(runCtx) }()
	addr := env("WARDEN_SANDBOXD_ADDR", ":8083")
	slog.Info("warden sandboxd listening", "addr", addr)
	err = httpx.Serve(ctx, addr, httpx.RequireToken(must("WARDEN_SANDBOXD_TOKEN"), s.Handler()))
	cancel()
	<-done
	if err != nil {
		return err
	}
	return s.Close()
}

func runUser(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "add" {
		return fmt.Errorf("用法: warden user add ...")
	}
	fs := flag.NewFlagSet("user add", flag.ExitOnError)
	username := fs.String("username", "", "")
	password := fs.String("password", "", "")
	display := fs.String("display", "", "")
	team := fs.String("team", "", "")
	roleList := fs.String("roles", "", "")
	scopes := fs.String("scopes", `{}`, "")
	_ = fs.Parse(args[1:])
	if *username == "" || len(*password) < 8 {
		return fmt.Errorf("需要 -username，且 -password 至少 8 位")
	}
	var sc map[string][]string
	if err := json.Unmarshal([]byte(*scopes), &sc); err != nil {
		return fmt.Errorf("-scopes: %w", err)
	}
	pool, err := openDB(ctx, true)
	if err != nil {
		return err
	}
	var rl []string
	for _, r := range strings.Split(*roleList, ",") {
		if r = strings.TrimSpace(r); r != "" {
			rl = append(rl, r)
		}
	}
	if *display == "" {
		*display = *username
	}
	if err := api.CreateUser(ctx, api.New(pool, nil, nil, nil, false), *username, *display, *password, *team, append([]string{}, rl...), sc); err != nil {
		return err
	}
	fmt.Println("ok")
	return nil
}

func runToken(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	username := fs.String("username", "", "")
	name := fs.String("name", "mcp", "")
	days := fs.Int("days", 90, "")
	_ = fs.Parse(args)
	pool, err := openDB(ctx, false)
	if err != nil {
		return err
	}
	tok, err := api.CreateToken(ctx, api.New(pool, nil, nil, nil, false), *username, *name, *days)
	if err != nil {
		return err
	}
	fmt.Println(tok)
	return nil
}

func runConnection(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "add" {
		return fmt.Errorf("用法: warden connection add ...")
	}
	fs := flag.NewFlagSet("connection add", flag.ExitOnError)
	name := fs.String("name", "", "")
	kind := fs.String("kind", "", "")
	endpoint := fs.String("endpoint", "", "")
	secretEnv := fs.String("secret-env", "", "从该环境变量读取密钥（避免出现在命令历史中）")
	cfg := fs.String("config", `{}`, "")
	_ = fs.Parse(args[1:])
	var config map[string]any
	if err := json.Unmarshal([]byte(*cfg), &config); err != nil {
		return fmt.Errorf("-config: %w", err)
	}
	pool, err := openDB(ctx, false)
	if err != nil {
		return err
	}
	b, err := broker.New(pool, must("WARDEN_BROKER_KEY"))
	if err != nil {
		return err
	}
	secret := ""
	if *secretEnv != "" {
		secret = os.Getenv(*secretEnv)
	}
	if err := b.PutConnection(ctx, broker.Connection{Name: *name, Kind: *kind, Endpoint: *endpoint, Config: config, Secret: secret}); err != nil {
		return err
	}
	fmt.Println("ok")
	return nil
}
