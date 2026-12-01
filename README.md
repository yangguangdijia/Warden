# Warden · AI 数字员工平台（M0）

私有化部署的 AI 数字员工平台：像申请账号一样申请 Bot，平台按角色模板生成 Charter、收窄权限、分配沙箱；Bot 接任务后在隔离环境里工作，所有动作经工具网关做策略判定、审批、预演、按版本写入、失败补偿和哈希链审计；自主等级随评测和线上表现逐级提升。

设计方案见《Warden 方案设计 v1》，实现架构见 [docs/architecture.md](docs/architecture.md)，安全边界见 [docs/security.md](docs/security.md)。

## 组件

| 服务 | 端口 | 职责 |
|---|---|---|
| `warden core` | 8080 | Web 工作台 + 管理端、REST API、MCP、Bot 申请/审批/版本/生命周期、任务 Harness、模型网关 |
| `warden gateway` | 8081 | 工具网关：JSON Schema 校验、策略（L0–L4、read/change/high）、预演、审批摘要绑定、CAS、验证、补偿、审计 |
| `warden broker` | 8082 | 凭据代理：连接密钥加密保存，按任务签发短期租约，按命名空间/仓库/方法限制，任务结束吊销 |
| `warden sandboxd` | 8083 | S1 沙箱：只读根、无网络、drop ALL、no-new-privileges、非 root、配额与超时、输出脱敏、asciinema 录像 |
| `warden lab` | 9090 | 演示用模拟 K8s + Prometheus（order-api CrashLoopBackOff 场景） |

内置角色模板：`roles/k8s-troubleshooter`（K8s 排障）、`roles/code-reviewer`（代码评审）。

## 快速开始（Docker Compose）

```bash
cp deploy/.env.example deploy/.env      # 修改所有 change-me 值
docker compose -f deploy/compose.yml --env-file deploy/.env --profile build build
docker compose -f deploy/compose.yml --env-file deploy/.env --profile lab up -d

# 创建账号（scopes 决定该用户能授予 Bot 的最大范围）
W="docker compose -f deploy/compose.yml --env-file deploy/.env exec core warden"
$W user add -username admin -password '...' -roles admin -scopes '{"clusters":["*"],"namespaces":["*"],"repos":["*"]}'
$W user add -username sec -password '...' -roles security,auditor
$W user add -username alice -password '...' -team sre -scopes '{"clusters":["lab"],"namespaces":["order"],"repos":["org/repo"]}'

# 注册连接（密钥从环境变量读取，只进入 broker）
docker compose -f deploy/compose.yml --env-file deploy/.env exec -e LAB=... broker warden connection add -name lab -kind k8s -endpoint http://lab:9090 -secret-env LAB
docker compose -f deploy/compose.yml --env-file deploy/.env exec broker warden connection add -name lab-prometheus -kind prometheus -endpoint http://lab:9090
docker compose -f deploy/compose.yml --env-file deploy/.env exec broker warden connection add -name github -kind git -endpoint https://api.github.com
```

打开 http://127.0.0.1:8080 。

## 验收流程（M0）

1. alice「申请 Bot」→ 选择 K8s 排障，集群 `lab`、命名空间 `order`，等级 L2 → 预览草案（超出权限的范围会被自动移除）→ 提交。
2. admin、sec 在「审批中心」通过 → Bot 以 L2 上线（首次上线最高 L2）。
3. alice 在「对话」里发：`order 命名空间的 order-api 一直在重启，请重启 order-api`。
4. Bot 规划 5 步，只读排查后定位根因（依赖数据库曾不可用），重启动作进入「待审批」；alice 作为负责人批准后，网关按 resourceVersion 执行并验证滚动完成。
5. 在「任务详情」查看步骤、工具调用、预演、审批、审计；在「审计」页校验哈希链。
6. 代码评审 Bot：仓库代码只在 S1 沙箱中检出和检查，可在任务详情回放沙箱录像。

## 模型

`WARDEN_MODELS` 配置 OpenAI 兼容端点（DeepSeek、通义、vLLM 等），按 small/medium/large 分档路由、记账、限流、缓存、预算控制。未配置时使用内置离线确定性模型（按角色预案执行），便于演示和测试。

## MCP

`POST /mcp`（Bearer API 令牌：`warden token -username alice`）提供 `list_bots`、`delegate_task`、`get_task`、`list_approvals`。LobeHub 等聊天客户端可以通过它派活和查看结果；审批只能在 Warden 管理端完成。

## 开发

```bash
go build ./... && go test ./...
WARDEN_TEST_DATABASE_URL=postgres://... go test ./internal/audit   # 需要可丢弃的数据库
```

## M0 暂不包含

NATS、MinIO（以 PostgreSQL 和本地卷代替）、OIDC/LDAP（本地账号，接口预留）、出网代理白名单、S2/S3 沙箱、eBPF 审计、终端接管、Watcher、Gym、Critic、技能固化、多 Bot 协作。
