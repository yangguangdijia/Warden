// Command warden runs every Warden service: core, gateway, broker, sandboxd, and admin CLIs.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/broker"
	"github.com/yangguangdijia/warden/core/api"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/harness"
	"github.com/yangguangdijia/warden/core/memory"
	"github.com/yangguangdijia/warden/core/missions"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/core/notify"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/core/roles"
	"github.com/yangguangdijia/warden/core/schedules"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/core/users"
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
  user add -username u [-password-file f] [-display 名] [-team t] [-roles admin,security,auditor,lead（lead 须同时指定 -team）] [-scopes '{...}'] [-update]
                                   未给 -password-file 时从标准输入读一行密码；默认不覆盖已有账号
  user reset-password -username u  生成临时密码（下次登录强制修改），并吊销其会话与令牌
  user disable|enable -username u  禁用/启用账号（禁用同时吊销会话、令牌与其发起的执行授权）
  token -username u [-name n] [-days 90]     为 MCP/自动化客户端签发 API 令牌
  model-config reencrypt           用 WARDEN_MODEL_CONFIG_KEY 加密数据库中明文保存的模型 API Key
  release-evidence inspect         只读解释已提供的合成评测结果，不启用版本
  connection add -name n -kind k8s|prometheus|git|xingshu -endpoint URL [-secret-env VAR] [-config '{...}']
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
	case "model-config":
		err = runModelConfig(ctx, os.Args[2:], os.Stdout)
	case "release-evidence":
		err = runReleaseEvidence(os.Args[2:], os.Stdout)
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
	if err := models.VerifyCredentialProtection(ctx); err != nil {
		return fmt.Errorf("模型凭据保护检查失败: %w", err)
	}
	if err := models.LoadActiveConfig(ctx); err != nil {
		return fmt.Errorf("load model config: %w", err)
	}
	pollEvery := modelgw.DefaultConfigPollInterval
	if v := os.Getenv("WARDEN_MODEL_CONFIG_POLL_INTERVAL"); v != "" {
		if pollEvery, err = time.ParseDuration(v); err != nil || pollEvery < 100*time.Millisecond || pollEvery > 10*time.Minute {
			return fmt.Errorf("invalid WARDEN_MODEL_CONFIG_POLL_INTERVAL")
		}
	}
	go models.WatchConfig(ctx, pollEvery)
	go models.RunReservationReaper(ctx, 30*time.Second)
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
	// 先规划后审批：评审前的只读规划（工具调用经网关 /v1/plan-invoke，受规划授权约束）。
	go harness.NewPlanner(pool, models, gw).WithGate(execGate).Run(ctx)
	go (&missions.Service{Pool: pool}).Run(ctx, 2*time.Second)
	go (schedules.Service{Pool: pool, Jobs: []func(context.Context) error{
		func(ctx context.Context) error { _, err := (plans.ReviewSweeper{Pool: pool}).Sweep(ctx); return err },
		func(ctx context.Context) error {
			_, err := (notify.Dispatcher{Pool: pool}).DeliverDue(ctx, 50)
			return err
		},
	}}).Run(ctx)
	boot := users.BootstrapConfigFromEnv(os.Getenv)
	if res, err := (users.Service{Pool: pool}).Bootstrap(ctx, boot); err != nil {
		return fmt.Errorf("初始化管理员: %w", err)
	} else if res.Created && res.PasswordFile != "" {
		slog.Warn("已创建初始管理员，首次登录须修改密码", "username", res.Username, "passwordFile", res.PasswordFile)
	} else if res.Created {
		slog.Info("已按 WARDEN_BOOTSTRAP_ADMIN_PASSWORD_FILE 创建初始管理员", "username", res.Username)
	}
	srv := api.New(pool, models, gw, web.FS(), env("WARDEN_SECURE_COOKIE", "false") == "true").WithExecutionGate(execGate)
	srv.SetBootstrap(boot)
	if tok := os.Getenv("WARDEN_BROKER_ADMIN_TOKEN"); tok != "" {
		srv.SetEnvBroker(httpx.NewClient(env("WARDEN_BROKER_URL", "http://localhost:8082"), tok, 6*time.Minute))
		go srv.EnvMap().Run(ctx, time.Minute)
	} else {
		slog.Warn("未配置 WARDEN_BROKER_ADMIN_TOKEN：环境地图只读，无法登记连接或扫描")
	}
	if mem0URL := os.Getenv("WARDEN_MEM0_URL"); mem0URL != "" {
		timeout := 3 * time.Second
		if value := os.Getenv("WARDEN_MEM0_TIMEOUT"); value != "" {
			var err error
			timeout, err = time.ParseDuration(value)
			if err != nil || timeout <= 0 {
				return fmt.Errorf("invalid WARDEN_MEM0_TIMEOUT")
			}
		}
		adapter, err := memory.NewMem0Adapter(memory.Mem0Config{URL: mem0URL, Token: os.Getenv("WARDEN_MEM0_TOKEN"), Timeout: timeout, AllowRemote: os.Getenv("WARDEN_MEM0_ALLOW_REMOTE") == "true", TopK: 500}, memory.Service{Pool: pool})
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
	// 企业身份：按 WARDEN_SSO_SYNC_INTERVAL 定时停用离职/长期未登录账号（需在「身份接入」开启自动停用）。
	ssoSync := 24 * time.Hour
	if v := os.Getenv("WARDEN_SSO_SYNC_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return fmt.Errorf("invalid WARDEN_SSO_SYNC_INTERVAL")
		}
		ssoSync = d
	}
	go srv.SSO().RunSyncLoop(ctx, ssoSync, nil)
	addr := env("WARDEN_CORE_ADDR", ":8080")
	slog.Info("warden core listening", "addr", addr)
	go (tasks.ReceiptDeliverer{Pool: pool, Sinks: receiptSinks(config)}).Run(ctx, 2*time.Second)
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
	// The console-facing admin API (connection onboarding, read-only discovery) uses its own
	// token so the tool gateway, which holds WARDEN_BROKER_TOKEN, cannot reach it.
	return httpx.Serve(ctx, addr, b.Mount(must("WARDEN_BROKER_TOKEN"), os.Getenv("WARDEN_BROKER_ADMIN_TOKEN")))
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
	if len(args) == 0 {
		return fmt.Errorf("用法: warden user add|reset-password|disable|enable ...")
	}
	sub := args[0]
	fs := flag.NewFlagSet("user "+sub, flag.ExitOnError)
	username := fs.String("username", "", "")
	switch sub {
	case "add":
		passwordFile := fs.String("password-file", "", "")
		password := fs.String("password", "", "已弃用：会出现在进程列表中，请改用 -password-file 或标准输入")
		display := fs.String("display", "", "")
		team := fs.String("team", "", "")
		roleList := fs.String("roles", "", "")
		scopes := fs.String("scopes", `{}`, "")
		update := fs.Bool("update", false, "覆盖已存在的账号")
		_ = fs.Parse(args[1:])
		if *username == "" {
			return fmt.Errorf("需要 -username")
		}
		pw, err := readPassword(*passwordFile, *password)
		if err != nil {
			return err
		}
		var sc charter.Scope
		if err := json.Unmarshal([]byte(*scopes), &sc); err != nil {
			return fmt.Errorf("-scopes: %w", err)
		}
		pool, err := openDB(ctx, true)
		if err != nil {
			return err
		}
		defer pool.Close()
		if err := (users.Service{Pool: pool}).UpsertCLI(ctx, *username, *display, pw, *team, strings.Split(*roleList, ","), sc, *update); err != nil {
			return err
		}
	case "reset-password", "disable", "enable":
		_ = fs.Parse(args[1:])
		if *username == "" {
			return fmt.Errorf("需要 -username")
		}
		pool, err := openDB(ctx, true)
		if err != nil {
			return err
		}
		defer pool.Close()
		svc := users.Service{Pool: pool}
		id, err := svc.FindID(ctx, *username)
		if err != nil {
			return err
		}
		switch sub {
		case "reset-password":
			temp, err := svc.ResetPassword(ctx, "system:cli", id)
			if err != nil {
				return err
			}
			fmt.Println(temp)
			return nil
		default:
			// The CLI is break-glass: it is not an account, so self-protection does not apply.
			if err := svc.SetDisabled(ctx, "", "system:cli", id, sub == "disable"); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("用法: warden user add|reset-password|disable|enable ...")
	}
	fmt.Println("ok")
	return nil
}

// readPassword takes a password from a file, the deprecated flag, or one line of stdin.
func readPassword(file, flagValue string) (string, error) {
	switch {
	case file != "":
		b, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	case flagValue != "":
		fmt.Fprintln(os.Stderr, "警告：-password 会出现在进程列表和 shell 历史中，请改用 -password-file 或标准输入")
		return flagValue, nil
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("未从标准输入读到密码")
	}
	return strings.TrimRight(line, "\r\n"), nil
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

func runModelConfig(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 1 || args[0] != "reencrypt" {
		return fmt.Errorf("用法: warden model-config reencrypt")
	}
	pool, err := openDB(ctx, false)
	if err != nil {
		return err
	}
	defer pool.Close()
	n, err := modelgw.ReencryptStoredCredentials(ctx, pool, "system:cli")
	if err != nil {
		return fmt.Errorf("加密迁移失败: %w", err)
	}
	fmt.Fprintf(out, "已加密 %d 行明文模型凭据\n", n)
	return nil
}
