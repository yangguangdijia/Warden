# Warden · AI 数字员工平台

Warden 管理 Bot 的身份、任务和权限。每个 Bot 有负责人、角色、版本化的 Charter 和信任等级。共享 worker 领取任务；工具调用经过网关，只有需要隔离执行的步骤才使用沙箱。参见[本版发布说明](docs/releases/v0.2.1-preview.md)。

**Bot 属于平台，不是被管理集群里的 Pod。** 创建或启动 Bot 不会在目标 Kubernetes 中创建 Deployment、ServiceAccount 或常驻进程。Warden 可以用 Compose 部署在云机，家里的 K8s 是独立的目标。没有连通目标时仍可测试平台和内置 `lab`；真实巡检需要凭据代理能通过私网访问目标 API，并持有对应命名空间的只读权限。不要把家庭集群的 API 暴露到公网。

产品设计与分期见 [Warden 方案设计 v2](docs/design/warden-design-v2.md)，实现架构见 [docs/architecture.md](docs/architecture.md)，安全边界见 [docs/security.md](docs/security.md)。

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

## 首次验收（模拟集群）

1. alice「申请 Bot」→ 选择 K8s 排障，集群 `lab`、命名空间 `order`，等级 L2 → 预览草案（超出权限的范围会被自动移除）→ 提交。
2. admin、sec 在「审批中心」通过 → Bot 以 L2 上线（首次上线最高 L2）。
3. alice 在「对话」里发：`order 命名空间的 order-api 一直在重启，请重启 order-api`。
4. 查看只读排查结果和重启提案。在「Bot 详情 → 影子期」查看观察窗口、提案和评分；独立管理员或安全人员记录实际人工处置，管理员在期满且满足条件后放行。放行不会提升信任等级。详见[影子期与审批前检查](docs/shadow-critic.md)。
5. 在「审批中心」查看工具审批单上的 Critic 判定及原因（自动拦截单列在「已驳回」）。在「任务详情」查看步骤、工具调用和预演，在「审计」页校验哈希链。
6. 代码评审 Bot：仓库代码只在 S1 沙箱中检出和检查，可在任务详情回放沙箱录像。

[`v0.2.1-preview`](https://github.com/yangguangdijia/Warden/releases/tag/v0.2.1-preview) 的新增界面已用本地 Edge、真实登录和独立 PostgreSQL 验证。此前 [`v0.2.0-preview`](https://github.com/yangguangdijia/Warden/releases/tag/v0.2.0-preview) 已在 Linux 云机通过模拟集群 HTTP 验收。这两次验收均未连接真实 Kubernetes；详见[本版验收范围](docs/releases/v0.2.1-preview.md#验收范围)。

## 模型

`WARDEN_MODELS` 配置 OpenAI 兼容端点（DeepSeek、通义、vLLM 等），按 small/medium/large 分档路由、记账、限流、缓存、预算控制。未配置时使用内置离线确定性模型（按角色预案执行），便于演示和测试。

## MCP

`POST /mcp`（Bearer API 令牌：`warden token -username alice`）提供 `list_bots`、`delegate_task`、`get_task`、`list_approvals`，以及 `dispatch_mission` 和 `get_mission`。LobeHub 等聊天客户端可以通过它派活和查看结果；审批只能在 Warden 管理端完成。

## 开发

```bash
go build ./... && go test ./...
WARDEN_TEST_DATABASE_URL=postgres://... go test ./internal/audit   # 需要可丢弃的数据库
```

要用真实登录和网关记录验收影子期及审批页，先在 Python 环境安装 `playwright==1.55.0` 和 Chromium，再用可丢弃的 PostgreSQL 运行 `WARDEN_BROWSER_PYTHON=python WARDEN_TEST_DATABASE_URL=postgres://... go test -tags e2e ./test/e2e -run TestLocalGovernanceConsole -v`。

## 任务网络与值守

在「任务网络」输入需求，自动匹配可见 Bot 或手动选择。并行任务可独立运行；接力任务等待上游成功。任务详情保留上游资料和委派来源。

在「值守规则」创建规则后，立即保存一次性令牌。接收地址使用独立的值守令牌，不使用用户会话。建议从“只入晨报”或 L1“只出方案”开始验证。

```bash
curl -fsS http://127.0.0.1:8080/api/missions -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"input":"排查 order 命名空间的 Pod","auto":true}'
curl -fsS "http://127.0.0.1:8080/hooks/$WATCH_ID" -H "X-Warden-Token: $WATCH_TOKEN" -H "Content-Type: application/json" -d '{"id":"incident-1","title":"OrderApiDown","severity":"warning"}'
```

升级前备份 PostgreSQL 并演练恢复；旧版镜像回退不会撤销数据库迁移。后台服务无需向宿主机发布端口。部署边界和验收方法见 [P1 运行手册](docs/operations-p1.md)。

## 后续路线图

已有[周期巡检与离线 Gym 回放](docs/operations-p1.md)、确定性的审批前检查，以及[只读技能提议、评测、审批和回滚](docs/skills.md)。离线回放不作为提权证据；技能只支持对 Pod、事件和 Deployment 的读取，不是任意脚本。

仍待完成的范围包括完整 Gym 运行体系、更多技能类型、多租户与企业身份接入、S2/S3 沙箱、出口代理、NATS/MinIO 和高可用验收。
