# Warden M0 架构与接口约定

本文档对应《Warden 方案设计 v1》第 4、6、7、8、13、16 节，描述 M0 实际实现。

## 进程与职责

单个 Go 二进制 `warden`，按子命令运行为不同服务（同一镜像）：

| 服务 | 子命令 | 端口 | 职责 | 能访问 |
| --- | --- | --- | --- | --- |
| warden-core | `warden core` | 8080 | Web 工作台/管理端、REST API、MCP、Bot 管理、任务工作流、Harness、模型网关、审批中心、急停 | PostgreSQL、gateway、模型 API |
| warden-gateway | `warden gateway` | 8081 | 工具网关：Schema 校验、策略（人×Bot×资源）、风险分级、预演、审批摘要绑定、按版本写入、验证、失败补偿、工具调用审计 | PostgreSQL、broker、sandboxd |
| warden-broker | `warden broker` | 8082 | 凭据代理：连接密钥加密保存（AES-GCM），按任务签发租约，代为连接（HTTP 代理 / git 检出），K8s TokenRequest 短期令牌，任务结束吊销 | PostgreSQL、目标系统 |
| warden-sandboxd | `warden sandboxd` | 8083 | S1 强化容器沙箱：预热池、执行、冻结/解冻、录像（asciinema v2）、输出脱敏、销毁 | Docker Engine socket |

服务间使用各自独立的 Bearer 令牌（`WARDEN_GATEWAY_TOKEN`、`WARDEN_BROKER_TOKEN`、`WARDEN_SANDBOXD_TOKEN`）。

关键约束：模型只产出「意图」（工具调用）；所有副作用都由 gateway 在连接器或沙箱中完成。core 与模型都拿不到凭据；gateway 也拿不到——它通过 broker 的租约代连。沙箱默认无网络、无凭据。

## 数据模型

见 `internal/db/migrations/001_init.sql`。核心表与方案第 13 节一致；`memories`(pgvector) 留到 M1。`audit_log` 为哈希链 + 触发器禁止 UPDATE/DELETE。

## 生命周期

Bot：`draft → pending_approval → (evaluating → shadow，M2 启用) → running ⇄ paused → degraded → retired → archived`。
M0 没有 Gym：审批人可授予的初始信任等级最高 L2，L3 需评测证据（M2）。

任务：`queued → planning → running → waiting_approval → running … → completed | needs_human | failed | stopped`，`paused` 由人工控制。
工作流持久化在 `tasks/task_steps(transcript)`，worker 通过租约认领，重启后从未完成步骤恢复。

## 策略（core/policy）

顺序：急停 → Bot 状态 → Charter 过期 → 工具 allow/deny → 资源范围（Bot、负责人、发起人三者都要覆盖）→ 生产环境 change 升级为 high → 沙箱级别 → 风险：read 允许；high 若 forbidden 拒绝，否则负责人+安全双审批；change：变更窗口、L0 拒绝、L1 仅出方案(propose)、L2 负责人审批、L3 白名单自动（`risk.change: auto_whitelist` 且在 `tools.autoApprove`）、L4 自动。

## 工具网关 API（gateway）

- `GET /v1/tools` → 工具目录 `{name, description, risk, minSandbox, schema}`
- `POST /v1/invoke {taskId, stepIdx, tool, args, approvalId?}` → `{toolCallId, status, decision, risk, result, error, approvalId, message}`；status ∈ ok | error | denied | approval_required | proposed | compensated | rejected
- `POST /v1/tasks/{id}/freeze|thaw|finish`
- `GET /v1/sandboxes`；`POST /v1/estop`

审批绑定：变更先预演，得到 `plan`（含前置条件，如 Deployment `generation/replicas`）；摘要 = sha256([taskId, botId, botVersion, tool, args, plan.precondition])。执行前重新预演并重算摘要，不一致即「计划已失效」；审批单原子地 `approved → consumed`，只能用一次。执行用 resourceVersion CAS 写入，验证失败则回滚并复验（status=compensated）。

## 凭据代理 API（broker）

- `POST /v1/leases {taskId, botId, connection, scope{namespaces, repos, methods}, ttlSeconds}` → `{leaseId, expiresAt}`
- `POST /v1/proxy {leaseId, method, path, query, body}` → `{status, body}`；按连接类型校验路径（k8s 只能访问租约内命名空间；prometheus 只能 query/query_range；github 只能访问租约内仓库）
- `POST /v1/git/archive {leaseId, repo, ref}` → tar 流（含 .git，浅克隆）
- `POST /v1/leases/revoke {taskId}`；`GET /v1/connections`（不含密钥）
- 连接用 `warden connection add` 维护，密钥以 `WARDEN_BROKER_KEY` 加密

## 沙箱 API（sandboxd）

- `POST /v1/sandboxes {taskId, botId, image, limits}` → `{id}`：`--read-only`、`cap-drop ALL`、`no-new-privileges`、默认 seccomp、`network=none`、非 root、pids/内存/CPU 配额、tmpfs `/tmp`、每任务独立卷 `/workspace`
- `POST /v1/sandboxes/{id}/exec {command, timeoutSec, actor}` → `{exitCode, stdout, stderr, durationMs, redacted, cast}`
- `PUT /v1/sandboxes/{id}/archive`（tar 写入 /workspace）；`POST .../pause|resume`；`DELETE` → `{files}`；`GET /v1/sandboxes`、`GET /v1/pool`

## Harness（core/harness）

1. 规划：中模型按角色预案（playbook）+ 工具目录产出 3–8 步 JSON 计划，校验失败结构化反馈重试 ≤3 次，仍失败回落到角色预案。
2. 每步只给该步上下文与工具；工具结果标记为不可信数据并脱敏后进上下文。
3. 判据由验证器判断（`tool_succeeded`、`exit_code_zero`、`none`），不由模型判断；未过判据反馈重试 ≤3 次，再升级到大模型，仍失败则 `needs_human`。
4. 任务笔记（facts / excluded / todo）代替整段对话回灌。
5. 终稿按 Charter 输出格式（结论-证据-方案-风险），证据引用 tool_call id；置信度 = min(模型自评, 已验证步骤占比)，低于 Charter 阈值进入 `needs_human`。

## 模型网关（core/modelgw）

`WARDEN_MODELS` 配置 OpenAI 兼容提供方及档位（small/medium/large）、单价；按档路由与降级、限流（每分钟请求数）、温度 0 请求的精确缓存、按 Bot/任务记账到 `usage_ledger`，超出 Charter 月预算拒绝调用。未配置时使用内置离线确定性模型 `offline`（依角色预案与证据工作，用于演示与测试）。

## M0 未实现（按路线图后续阶段）

NATS 事件总线（M0 用 PostgreSQL 轮询）、MinIO（录像存 PostgreSQL）、OIDC/LDAP（M0 本地账号 + API 令牌）、出口代理白名单（M0 沙箱一律无网络）、S2/S3/孪生环境、eBPF 审计、终端接管、Watcher/晨报/IM（M1）、Gym/影子期/Critic（M2）、技能固化/多 Bot 协作（M3）。
