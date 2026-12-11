# Warden Unreleased: P0 Execution Authorization Closed Loop (`ExecutionGrant`)

> **状态**：未发布（本地开发分支 `feat/p0-execution-grant`，基于 PR #6 基线 `17fb625` / `cb8a5a1`）。尚未提交、推送或发布到 [GitHub Releases](https://github.com/yangguangdijia/Warden/releases)。

本次变更实现 Warden V3 的 **P0 执行授权闭环**，在不改动前端页面与部署架构的前提下，将「需求评审」到「受控执行」收敛为单一不可绕过的授权主路径，并保持**默认关闭（Fail-Closed）**。

## 核心能力

1. **`ExecutionGrant` 数据模型与迁移（`009_execution_grants.sql`）**
   - 扩展 `plan_decisions` 允许 `'approve'` 决策。
   - 新增 `execution_grants` 表：绑定 `plan_id`、`revision`、`digest`、`bot_id`、`bot_version`、`requested_by`、`issued_by_user_id`（数据库约束禁止自批）、`step_allowlist`、`target_scope`、`max_executions`、`executions_used`、`idempotency_key`、`expires_at`、`audit_seq` 与外键约束。
   - 新增 `execution_grant_uses` 表（主键 `(grant_id, invocation_id)`），防止工具调用重放消费。
   - 在 `tasks` 表新增 `grant_id`（唯一外键），并添加 `protect_execution_grants_trigger` 保护核心绑定字段不可篡改及终态（`consumed`/`revoked`/`expired`）不可逆转。

2. **原子化 `Approve -> Grant -> Enqueue` 事务**
   - `core/plans/approval_tx.go` 与 `core/plans/store.go` 实现单一事务内的原子流转：门禁校验 → 急停校验 → 独立评审人/版本/摘要/有效期/Bot 版本一致性校验 → 记录 `approve` 决策 → 签发 `ExecutionGrant` → 写入带 `grant_id` 的任务 → 绑定 `grant.task_id` → 写审计与站内通知。
   - 任一步失败即整体回滚；支持 `idempotencyKey` 重试幂等与并发竞争下「最多成功签发一次」。

3. **入口、Worker、Gateway 三层防御与旁路封口**
   - **默认 Fail-Closed**：`core/grants.GateFromEnv()` 读取 `WARDEN_EXECUTION_ENABLED`，仅当显式为 `"true"` 时放行，否则 `core`（API 与 Harness Worker）及 `gateway` 均保持关闭。
   - **任务入队防线**：`core/tasks.Insert` 强制要求合法 `GrantID` 并在事务内校验对应 `execution_grants` 记录有效且未绑定；全仓生产代码中仅 `core/plans/store.go` 审批事务可调用 `tasks.Insert`。
   - **旁路封口**：以下直接无授权派发入口均已阻断（返回 `409 direct_dispatch_blocked` 或写入阻断审计）：
     - REST / 聊天：`api.Server.CreateTask`、`api.Server.postMessage`
     - MCP：`delegate_task`、`dispatch_mission`
     - 任务网络：`missions.Service.Create`
     - 技能派发：`skills.Service.Dispatch`
     - 周期与值守：`schedules.Service.Tick`、`watch.Service.process`
     - 协作委派：`gateway.delegate`（`bot.delegate`）
   - **撤销与急停联动**：新增 `GET /api/v3/grants/{id}` 与 `POST /api/v3/grants/{id}/revoke`（仅人类登录会话）；触发 E-Stop 时同事务联动撤销范围内授权；Harness Worker 认领 SQL、任务/步骤前检查与 Gateway `Invoke` 均实时校验门禁、E-Stop、授权状态、摘要、步骤白名单、目标范围、红线（`policy.RedLine`）与重放保护。

## 验证现状与上线前边界

- **本地验证（无 PostgreSQL）**：`gofmt -l .` 输出为空；`go build ./...`、`go vet ./...`、`go test ./... -p 1 -count=1` 和 `go test -tags e2e -c ./test/e2e` 均退出码 0。数据库用例因未设置 `WARDEN_TEST_DATABASE_URL` 而跳过；测试替身不代表 PostgreSQL 事务已验收。
- **未验证项（启用执行前必做）**：本机无 Docker 或 PostgreSQL 17，52 项依赖 `WARDEN_TEST_DATABASE_URL` 的集成测试均处于 `SKIP` 状态（未计入通过）。在开启 `WARDEN_EXECUTION_ENABLED=true` 之前，必须在独立可丢弃的 PostgreSQL 17 实例上完成：
  1. `008_plan_intake.sql` + `009_execution_grants.sql` 迁移与触发器约束实库验证；
  2. 全量 `WARDEN_TEST_DATABASE_URL=... go test ./... -count=1 -v`（确认原有 V3 与新 P0 授权/撤销/急停集成测试均实际运行）；
  3. 端到端 HTTP 登录审批 → 签发 Grant → Worker 认领 → Gateway 调用 → 消费终态与回滚/急停演练。
