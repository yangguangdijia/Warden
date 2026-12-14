# Warden

**给 SRE 和平台团队的可控 AI 运维工作台。**

把排障、巡检和代码复核交给有明确权限的 Bot。值班人员能看到结论和证据；涉及变更时，审批人能先核对目标、影响和回滚措施，再决定是否放行。

[本地试用](#本地试用) · [云机部署](#云机部署) · [架构与边界](#架构与边界) · [V3 需求评审预览](#v3-需求评审预览) · [v0.2.3-preview.1 发布说明](docs/releases/v0.2.3-preview.1.md)

![Warden 工作台演示：近期待审批任务和可筛选的 Bot 列表](docs/images/workbench.png)

*工作台截图使用模拟数据。*

## 为什么用 Warden

排障结论如果只留在聊天记录里，下一班要重查证据。给自动化脚本一把长期凭据，又很难说明它能动哪里、哪次变更是谁允许的。Warden 把这三件事放进同一条任务记录：**能查什么、谁准许变更、执行后发生了什么**。

| 你要解决的问题 | Warden 怎么做 |
| --- | --- |
| **接班不从头排查** | 任务详情保留结论、证据、步骤、工具调用和关联审批。工作台把待审批、暂停和需人工的任务归到「需关注」。 |
| **先试用 Bot，再考虑让它执行变更** | 每个 Bot 有负责人、信任等级和版本化的权限清单（Charter）。影子期可以读取，变更和委派只留下提案。期满也要由管理员按条件放行，不自动提权。 |
| **审批只对本次变更有效** | 网关先预演，再把审批绑定到任务、Bot 版本、参数和前置条件。目标已经变化时，旧审批不能继续用。审批前检查会拦截缺少影响说明、回滚措施或超出范围的提案。 |
| **不把长期凭据交给模型** | 凭据代理保存连接密钥，按任务签发限范围、限时的租约。工具调用经网关校验，管理端可校验审计哈希链，也可按全局、团队或 Bot 急停。 |

Warden 适合有重复巡检、排障交接或变更审批的团队。可以先用单个只读场景起步，再使用「周期任务」「值守规则」或「任务网络」。值守建议先只入晨报，确认去重和限流符合预期后再启用派工。

## 飞书通知（未发布）

飞书通知默认关闭，使用官方 Go SDK v3.14.0（MIT）。启用时要求 `WARDEN_IM_ENABLED=true`，并配置 `WARDEN_IM_APP_ID`、`WARDEN_IM_APP_SECRET`、`WARDEN_IM_TENANT` 和可信 HTTPS `WARDEN_IM_ORIGIN`。不要把凭据发到聊天或提交到仓库。通知仅发送给受信任管理流程明确批准的群，卡片不含方案正文、目标或凭据。精确修订链接仍需本人 Web 会话鉴权和决策。

本切片未提供生产实名核验或绑定入驻流程，个人身份相关回调一律拒绝。发送结果不确定时不会自动重发，须人工核对；不保证外部 exactly-once。真实飞书连接和卡片展示未验证，详见 [未发布说明](docs/releases/unreleased-p1-feishu-im.md)。

## 本地试用

用内置 `lab` 模拟 Kubernetes 和 Prometheus。**不需要模型 API Key，也不会连接真实集群。** 以下命令在 Bash 中执行，需要 Git 和带 `--wait` 支持的 Docker Compose v2。Windows 可在启用了 Docker 集成的 WSL 中执行。

### 1. 启动控制台

```bash
git clone --branch v0.2.3-preview.1 https://github.com/yangguangdijia/Warden.git
cd Warden
(umask 077; cp -n deploy/.env.example deploy/.env)
```

编辑 `deploy/.env`，替换所有 `change-me` 值。数据库密码、每个服务令牌、凭据加密主密钥和模拟集群令牌分别生成，不要复用。可用 `openssl rand -hex 32` 生成 URL 安全的随机值。试用时保留 `WARDEN_MODELS=` 和 `WARDEN_SECURE_COOKIE=false`，不要提交 `.env`。

```bash
wcompose() { docker compose --env-file deploy/.env -f deploy/compose.yml "$@"; }
wcompose build core
wcompose --profile lab up -d --wait core gateway broker lab
curl --fail --silent --show-error http://127.0.0.1:8080/healthz
```

预期返回 `{"ok":true}`。此启动方式不运行沙箱服务，不把 Docker 套接字挂进容器。

### 2. 创建账号和模拟连接

在同一个 Bash 窗口执行。为三个账号设置不同密码。提示符不会回显密码，但 `warden user add` 仍通过进程参数接收密码，请只在可信主机上创建账号。

```bash
add_demo_user() (
  read -rsp "为 $1 设置密码（至少 8 位）: " user_password || exit 1
  printf '\n'
  wcompose exec -T core warden user add -username "$1" -password "$user_password" "${@:2}"
)
add_demo_user demo-admin -roles admin
add_demo_user demo-security -roles security
add_demo_user demo-operator -team sre -scopes '{"clusters":["lab"],"namespaces":["order"]}'

wcompose --profile lab exec -T lab sh -ec 'test -n "$WARDEN_LAB_TOKEN"; printf "%s\n" "$WARDEN_LAB_TOKEN"' |
  wcompose exec -T broker sh -ec '
    IFS= read -r WARDEN_LAB_TOKEN
    export WARDEN_LAB_TOKEN
    exec warden connection add -name lab -kind k8s -endpoint http://lab:9090 -secret-env WARDEN_LAB_TOKEN
  '
wcompose exec -T broker warden connection add -name lab-prometheus -kind prometheus -endpoint http://lab:9090
```

### 3. 走一遍「查证据，不碰生产」流程

1. 打开 [控制台](http://127.0.0.1:8080/)，用 `demo-operator` 在「申请 Bot」选择 **K8s 排障**，名称填 `order-sre`，范围填 `lab` / `order`，申请 L2。先看草案，再提交。
2. 分别使用 `demo-admin` 和 `demo-security` 在「审批中心」通过申请。
3. 回到申请账号，从「我的 Bot」点击 `order-sre` 的「对话」。发送：`查明 lab 集群 order 命名空间的 order-api 为何进入 CrashLoopBackOff，并给出处置建议。` 从「查看执行过程」进入任务详情，核对 Pod、事件和日志证据。
4. 想看影子期如何拦住变更，可以再发：`lab 集群 order 命名空间的 order-api 一直在重启，请重启 order-api`。在「Bot 详情 → 影子期」查看重启提案。演示不需要放行，模拟工作负载也不会被重启。

日常使用时，按 `Ctrl+K`（macOS：`⌘K`）跳转页面或 Bot。任务看板可按状态和关键词筛选自己发起的最近 200 项任务。临时停用试用环境可运行 `wcompose --profile lab down`，保留数据库卷，不加 `-v`。

## 环境体检和支持包

运行 `warden doctor` 检查数据库、迁移、审计链、Broker 密钥、Docker 套接字和模型配置。使用 `warden doctor -json` 获取机器可读结果；任一检查失败时命令返回非零状态。未配置模型时使用离线模型并提示警告。默认不探测外部模型，只有显式传入 `-probe-models` 才会发起探活。

运行 `warden support-bundle -out support.tar.gz -audit-limit 200` 生成诊断包。包仅包含环境变量的设置状态，不包含环境变量值，并对内容进行脱敏。环境变量名称本身会被列出，请勿在名称中放置秘密；诊断包仍可能包含敏感运维信息，分享前应在可信环境中检查并安全传输。为避免覆盖现有文件，输出路径必须不存在。

## 云机部署

| 方式 | 适用场景 | 做法 |
| --- | --- | --- |
| **单机 Compose + SSH** | 个人预览、团队内部试用 | 在 Linux 云机运行上面的 Compose 步骤。只在云机回环地址发布 Web 端口。从本机通过 SSH 转发访问。 |
| **Compose + 私网 HTTPS 入口** | 经过验收的团队环境 | 按上面配置 `.env`、构建 `core`，设置 `WARDEN_SECURE_COOKIE=true`。不带 `lab`，用 `wcompose up -d --wait postgres core gateway broker` 启动，再由私网 HTTPS 反向代理转发到 `127.0.0.1:8080`。 |
| **Go 二进制 + PostgreSQL** | 已有进程托管和数据库 | 用 Go 1.26 构建 `./cmd/warden`，分别托管 `core`、`gateway` 和 `broker`。Web 已内嵌；进程之间如何连接见[架构文档](docs/architecture.md)，环境变量见[启动入口](cmd/warden/main.go)。 |

云机采用默认 Compose 端口时，从本机运行：

```bash
ssh -N -L 127.0.0.1:18080:127.0.0.1:8080 user@your-server
```

保持 SSH 窗口打开，再访问 [本机转发入口](http://127.0.0.1:18080/)。无需开放公网 Web 端口。PostgreSQL、工具网关、凭据代理和沙箱都不应直接发布到公网。

实际接入 Kubernetes 时，用 `warden connection add` 在凭据代理注册私网连接。从测试命名空间和只读权限开始，不要暴露集群 API。Bot 是 Warden 的逻辑身份；创建 Bot 不会在目标集群创建 Pod、Deployment 或 ServiceAccount。

需要 S1 沙箱的代码复核时，在专用 Linux 主机上部署完整 Compose 栈。用 `stat -c %g /var/run/docker.sock` 查 Docker 套接字组，将结果填入 `DOCKER_GID`，再运行 `wcompose --profile build build` 和 `wcompose up -d --wait`。`sandboxd` 能访问 Docker 套接字，应按宿主机级权限管理。沙箱守护进程还需要访问已迁移的 PostgreSQL。`WARDEN_SANDBOX_LOCK_PATH` 必须指向可写的独占锁文件；连接同一 Docker Engine 的所有 sandboxd 必须共享同一个锁文件对象，不只是容器内路径字符串相同。不同 Compose 项目或主机上的独立卷不构成共享锁，绕过锁直接连接 Docker 的进程也不受此保护。数据库不可用时不能安全对账；运行细节和未验证项见[未发布变更说明](docs/releases/unreleased-p0-sandbox-provider.md)。

生产部署资产包含 [systemd 安装指南](deploy/systemd/README.md)、[Helm Chart](deploy/helm/warden/) 和 [部署、备份恢复及回退手册](deploy/RUNBOOK.md)。升级前备份 PostgreSQL 并试恢复，保留旧镜像和凭据加密主密钥。回退程序不等于回退数据库；上述新资产的真实主机和集群验收范围以手册为准。

## 架构与边界

```text
Web / REST / MCP → core → 工具网关 → 凭据代理 → 目标系统
                              └──→ S1 沙箱（需要隔离执行时）
```

- **core** 提供工作台、审批、任务调度和模型网关，任务与审计记录存入 PostgreSQL。
- **工具网关** 按请求人、Bot 负责人和 Charter 的共同权限检查资源范围，再按风险决定是否放行。模型只提出意图，不直接调用目标系统。
- **可选模型**通过 `WARDEN_MODELS` 接入 OpenAI 兼容端点；留空使用基于角色预案的离线模型。离线结果用于演示和测试，不代表通用模型能力。
- **自动化入口**包括 REST、Webhook 和 MCP。MCP 提供按账号权限过滤的只读观察；直接派发受 P0 闸门阻断，不提供审批或命令执行。

当前是**预览版**。已覆盖独立 PostgreSQL、浏览器和模拟集群中的核心流程；本版未部署到云机。真实 Kubernetes、S1 沙箱、TLS 和高可用需要分别验收。完整 Gym、多租户、企业身份接入与 S2/S3 不在本版范围内。

[安全边界](docs/security.md) · [影子期和审批前检查](docs/shadow-critic.md) · [技能版本](docs/skills.md) · [设计与路线图](docs/design/warden-design-v2.md)

## V3 需求评审预览

**先审需求，不启动 Bot。** 这组后端 API 将需求、方案修订和处理意见单独保存，不进入执行队列。它不包含在上方固定的 `v0.2.3-preview.1` 试用标签中；使用含此改动的源码和可丢弃的 PostgreSQL 17 验证。

| 要做的事 | API 与预期结果 |
| --- | --- |
| 提交需求 | `POST /api/v3/requests`：传 `bot`、`input`、`idempotencyKey`，可填 `target`、`environment`、`steps` 和 `targetScope`。执行授权要求显式提供待审工具步骤；目标范围以结构化 `targetScope` 为准。响应包含 `requestId`、`planId`、`revision`、`digest`、`status`。项目成员可提交，未分组的 Bot 仅负责人可提交。 |
| 看方案及历史 | `GET /api/v3/plans/{id}`：用 `planId` 读取当前方案，`?revision=1` 读取指定版本。仅仍有权的发起人和该版本指派且仍在任的同团队 Bot 负责人可读。其他成员和没有相应权限的平台管理员不能凭链接读取。 |
| 退回或拒绝 | 指派的独立评审人用本人登录会话 `POST /api/v3/plans/{id}/decisions`，传 `expectedRevision`、`digest`、`idempotencyKey`、`decision`（`return` 或 `reject`）和 `reason`。发起人不能自评，API 令牌不能代人决定。同一有效决定重试不会重复写入；退回为 `changes_requested`，拒绝为终态 `rejected`。 |
| 提交修订 | 发起人 `POST /api/v3/plans/{id}/revisions`，传 `expectedRevision`、`digest` 和完整的 `input`、`target`、`environment`。返回新版本和摘要，旧版可查，旧版决定返回 `409`。每版有效期 24 小时。修订或补充材料不等于授权。 |

例如提交 `{"bot":"plan-demo","input":"整理本地示例的值班摘要","idempotencyKey":"summary-01"}`。因为目标和环境留空，状态为 `needs_clarification`。本阶段没有项目值班审批人登记，平台不指定替代人，也不向 Bot 负责人或群发待办；发起人仍可查看问题并提交修订。两项明确后，只能指派同团队、启用且不是发起人的当前 Bot 负责人；否则保持 `awaiting_reviewer`。有效指派、退回和拒绝会随审计写入相应站内通知。

站内通知固定指向当时的修订。在 Web 收件箱点击“打开”，会进入对应的 `#/plans/{id}?revision=N`，服务端仍对该精确版本重新鉴权；链接不会自动切换到最新版本。重复提交相同内容和幂等键不会创建第二份需求；Bot 后来暂停或过期，仍有历史读取权限的发起人也可用原键取回原方案。

### Web 治理指挥台

登录后进入整案指挥台，可从通知打开精确版本，并由受派独立评审人在本人会话中决定批准、退回或拒绝。待审队列由服务端按整案可见性过滤，最多返回 100 条；通知是独立入口，可打开历史版本。治理中心提供可见 Bot 的 Charter、影子期入口、MCP 工具边界和审计链校验；未提供查询的租约不会虚构展示。全局急停由管理员或安全人员操作，解除急停不会恢复此前吊销的 ExecutionGrant，须重新审批签发。IM 审批接入尚待后续切片，必须绑定实名用户并使用一次性防重放标识，高风险操作须回 Web 人工会话。

**默认不开启执行（Fail-Closed）。** 本分支在 V3 需求评审基线之上实现了 **P0 执行授权闭环（`ExecutionGrant`）**，但执行门禁 `WARDEN_EXECUTION_ENABLED` 默认关闭（`false`）。未显式开启时，即使有权的独立评审人对有效待审版本提交 `approve`，仍返回 `409 execution_grant_unavailable`，不会签发授权、派工或调用业务工具；Worker 不会认领任务，Gateway 也会拒绝工具执行。

### P0 执行授权闭环（未发布分支）

- **原子化 `Approve -> Grant -> Enqueue`**：显式设置 `WARDEN_EXECUTION_ENABLED=true` 后，受派独立评审人通过本人登录会话对当前有效待审修订提交 `approve`，在同一事务内原子完成「写入批准决定 → 签发绑定 `(plan_id, revision, digest, bot_version)` 的 `ExecutionGrant` → 写入带 `grant_id` 的任务 → 反向绑定 `task_id` → 写哈希链审计与站内通知」。任一步骤失败全部回滚，不存在半成品批准或无授权入队任务。
- **最小权限与防重放**：`ExecutionGrant` 强制显式非空 `stepAllowlist`（禁止空列表、通配 `*`、红线工具及超 Charter 工具）、受 `Charter ∩ Owner ∩ Requester ∩ Grant` 交集收窄的 `targetScope`、有界 TTL（1m–24h 且不超过方案有效期）及 `maxExecutions` 额度；支持 `idempotencyKey` 幂等、单次消费追踪（`execution_grant_uses`）与终态不可逆保护触发器。
- **撤销与急停联动**：新增 `GET /api/v3/grants/{id}` 与 `POST /api/v3/grants/{id}/revoke`（仅本人登录会话，API 令牌不可代操作）；触发急停（E-Stop）时同事务撤销作用域内所有未终态 `ExecutionGrant`，并在 Worker 与 Gateway 实时拦截。
- **旁路封口**：`tasks.Insert` 强制要求有效 `grant_id`；聊天（`postMessage`）、直接任务入口（`CreateTask`）、MCP（`delegate_task` / `dispatch_mission`）、任务网络（`missions.Create`）、技能派发（`skills.Dispatch`）、周期任务（`schedules.Tick`）、值守派工（`watch.process`）和协作委派（`bot.delegate`）均已关闭直接无授权入队。

在只用于测试的数据库设置 `WARDEN_TEST_DATABASE_URL`，从仓库根目录执行 `go test ./... -count=1 -v`。若输出中出现 `SKIP`（例如 `WARDEN_TEST_DATABASE_URL not set`），不可视为 PostgreSQL 17 实库验收通过。详见[未发布说明：P0 执行授权闭环](docs/releases/unreleased-p0-execution-grant.md)与[候选预览说明](docs/releases/v0.2.4-preview.md)。

### MCP 接入（未发布分支）

将支持 Streamable HTTP 的 MCP 客户端指向 `http://<warden-host>/mcp`，使用 Warden API token 的 `Authorization: Bearer <token>`，或使用已有登录会话 cookie。生产环境应通过可信 TLS 终止保护令牌。所有 POST、GET、DELETE 均需认证，SDK 会话绑定创建者的用户 ID；30 分钟空闲过期后需重新连接。

`list_bots`、`match_bots`、`get_mission`、`get_task`、`list_approvals` 仅按当前用户权限观察。`dispatch_mission` 和 `delegate_task` 保留兼容名称，但始终返回 `direct_dispatch_blocked`；审批决策及命令执行不通过 MCP 暴露。协议版本由官方 SDK 协商，未启用 SSE 事件重放。依赖固定为 `github.com/modelcontextprotocol/go-sdk v1.9.1`，许可处于 MIT 向 Apache-2.0 过渡期，详见[未发布说明](docs/releases/unreleased-p1-mcp-sdk.md)。

## 开发验证

用 Go 1.26 运行 `go build ./...` 和 `go test ./...`。设置 `WARDEN_TEST_DATABASE_URL` 后执行数据库用例，地址必须指向支持创建 schema 的可丢弃实例。

浏览器回归使用 Python、Playwright 和 Chromium。安装依赖后运行 `python -m unittest discover -s test/browser -v`；真实账号和网关记录的验收命令见[运行与验收手册](docs/operations-p1.md)。
