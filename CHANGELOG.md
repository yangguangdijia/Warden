# 更新日志

本文件记录 Warden 面向使用者的变更，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。升级前请备份 PostgreSQL 并验证可恢复；回退程序不会回退数据库迁移。

## [Unreleased]

### 新增

- 新增合成模型成本对账：逐笔核对预留与结算，按原团队、Bot、发起人、计划和角色归集，列出支出和有效预留。
- 新增团队与 Bot 月度余额取严预演，显式零限额不等同于未配置。账目不一致时不返回可用判定。
- 兼容与限制：未合并、未发布。仅新增离线 Go 接口，不改计价、在线预算、外部账单或数据库结构。尚未验证运行行为、并发与持久化。

- 合成评测结果 v1 契约与只读 `warden release-evidence inspect`，记录候选范围、版本、内容摘要、评测套件、出处及每例结果，不运行评测。
- 模型配置支持全局角色主备顺序及私有端点标记，沿用已有配置快照及启用门禁。

### 变更

- 角色模板发布、Bot 创建及版本切换（含回滚）、模型路由更新在启用前核对评测证据。缺失、过期、候选不符、低于阈值或红线未通过时拒绝；现有执行授权和信任规则不变。
- 模板和评测套件同事务启用。模板或 Charter 不能移除已有工具拒绝条目；模型路由更新的审计记录加入证据元数据，不包含 API Key。

- 任务模型输入仅能走经核验的私有地址，并在预算偏低时只在合规的执行/摘要链内选更低成本候选；预算耗尽阻止新任务入队，在途任务暂停下一步。

### 修复

- 非限流 4xx、未知响应及预算预留失败不再回落到其他供应商；从缓存取模型结果前也核对路由权限与预算耗尽状态。

## [v0.3.0-preview] - 2026-12-17

本版本把执行链路改为「需求 → 规划 → 评审 → 签发执行授权 → 执行」，所有直接派工入口均已关闭。执行默认关闭，升级前请阅读本节末尾的「升级注意」。

### 新增

- 执行授权（ExecutionGrant）：独立评审人批准方案后，在同一事务内签发授权并创建任务。授权绑定方案修订、摘要、Bot 版本、步骤白名单、目标范围、有效期和执行次数。查询与撤销接口为 `GET /api/v3/grants/{id}`、`POST /api/v3/grants/{id}/revoke`。变更步骤失败后可在同一授权下有限重试（默认首次 1 次加重试 2 次，批准时可用 `maxStepRetries` 调整为 0–5）；结果未知时不自动重试。任务详情新增「授权步骤执行记录」。
- 先规划后审批：带工具步骤的方案进入评审前，Bot 在短时只读授权下查看现状并生成执行计划（步骤、目标、固定参数、回滚与验证方式），变更步骤只做预演。计划生成前不能批准；受派评审人或发起人可要求重新规划（`POST /api/v3/plans/{id}/replan`），旧的确认随之作废。执行总开关关闭时只生成静态计划，不做只读观察和预演，方案页会注明。没有工具步骤的方案不经规划。方案详情返回 `planning`、`executionPlan`，任务详情返回 `planVsActual`。
- 执行偏离计划拦截：会改动资源的调用必须与已批准计划中的某一步一致（工具、固定参数、目标范围），否则网关拒绝该调用、记录 `plan.deviation`，任务转「需人工」，由发起人修订或让 Bot 重新规划后再次送审。只读调用不受计划约束。
- 评审策略：按 Bot 配置评审人来源（Bot 负责人、团队负责人或审批组）、所需批准人数（1 或 2）、高风险是否需安全复核、提醒与升级时间。高风险方案（含变更步骤且目标为生产环境，或使用目录中标为高风险的工具）至少需要两位不同评审人批准；规划完成后发现高风险步骤的方案会自动升级为需二人批准。团队内无人可审时转给管理员。可设置审批代理，代理人须本身具备该方案的评审资格且不是发起人。Web 新增「评审与通知」页，方案详情显示评审进度。
- 通知：计划就绪、待审、提醒与升级通知发给全部有效评审人及其在期代理人；启用飞书时计划就绪卡片同样发给全部评审人。超时未处理先提醒，再在升级时间与授权过期前 1 小时两者中较早的时刻升级给团队负责人（没有负责人时给管理员）。个人可选择额外推送到管理员配置的通用 Webhook、企业微信群机器人或邮件渠道；Webhook 带 `X-Warden-Timestamp` 与 `X-Warden-Signature` 签名头。
- 需求入口：Web 新增「下发任务」和「我的需求」。需求可填写优先级、截止时间、最多 5 个参考链接和 5 个附件（文本或图片，每个不超过 1MB），勾选 Bot 的具体工具和目标范围，提交前可查看只读的授权预览。飞书发送 `/任务 描述` 生成 24 小时有效的草稿，到 Web 补全后提交。「我的待办」按优先级、截止时间和等待时长排序，任务列表支持 `sort=priority`。
- 周期任务与值守规则改为生成需求，不再直接创建任务。规则可预设工具、目标范围和环境（`preset`）：有预设的需求直接进入评审，没有预设的停在「待补充」，由规则创建人补全后提交。每次生成需求时按 Bot 当前 Charter 重新检查预设，不符合的预设不使用，需求退回「待补充」并通知创建人。
- 任务实时进展：任务详情显示正在执行的步骤、等待原因和已等时长，通过 `GET /api/tasks/{id}/stream`（SSE，支持 `Last-Event-ID` 续传）实时更新，推送中断时退回轮询。
- 人工介入（`POST /api/tasks/{id}/intervene`）：任务需要人工处理时，可补充信息后继续、在授权次数内重试当前步骤或跳过只读步骤；运行中可取消进行中的只读调用。介入沿用原执行授权，不扩大权限。需要人工处理的任务保留授权，直到终止、完成或授权到期。
- 企业账号登录：支持 OpenID Connect（授权码 + PKCE），在「系统 → 身份接入」配置。组可映射到团队、团队负责人或平台角色，每次登录按组同步，手动添加的团队和角色不受影响。可开启「只允许企业账号登录」，此时非应急本地账号的会话失效、API 令牌吊销且不能再签发。支持标记离职和停用长期未登录账号。SCIM 尚未实现（`/scim/v2/` 返回 501）。
- 一人多团队：账号可属于多个团队，可见所属各团队的 Bot、任务与方案；团队负责人只对所领团队生效。用户接口与 `/api/me` 新增 `teams`、`leadTeams`，`team` 保留为主团队。被移出主团队时，主团队自动改为剩余团队中按名称排在最前的一个，没有剩余团队则清空，并写审计 `user.primary_team.reassign`。
- 环境地图：经凭据代理只读接入星枢、Kubernetes、Prometheus 和 Git，发现资源及其关系并合并；新发现的资源和后续变化需管理员或安全人员确认后生效。业务系统、环境、负责团队和重要级别只由人维护。侧栏新增「环境」分组，包含「环境地图」和「接入环境」向导。只从星枢发现的集群可以选为目标，但标为「不可执行」。
- Web 管理端改为清单优先：默认进入「我的待办」，侧栏按工作台、执行、治理、环境、系统分组，顶栏显示急停状态，`Ctrl K` 快速跳转。
- 治理中心、长期记忆治理（审核后生效、按范围召回、遗忘与墓碑）、可选 Mem0 召回、可选飞书通知、任务终态回执、请求追踪（`X-Trace-Id`、`GET /api/traces`）。
- 模型网关：管理端维护供应商配置和按 Bot 的月度预算；原生支持 Anthropic、Gemini、Azure OpenAI 和 Ollama 协议，提供厂商预置、连通性测试和模型列表；多实例配置自动同步。
- 运维：`warden doctor` 环境体检、`warden support-bundle` 脱敏诊断包、`warden model-config reencrypt`；systemd、Helm 与备份恢复脚本；首次启动自动创建管理员；Web 用户管理与「团队负责人」角色。
- 沙箱：工作卷身份核验失败时隔离保留取证，管理员或安全人员确认后清除（`POST /api/sandboxes/{id}/purge`）。

### 变更

- 评审人资格在决策时重新核验；同一评审人对同一修订只计一票，重放返回原结果。
- 团队负责人可对本团队任务使用暂停、继续、终止接口（`POST /api/tasks/{id}/control`），可操作的人与人工介入一致。看不到该任务的用户调用控制接口返回 404，与介入接口一致。
- 申请 Bot 时选择的团队必须是申请人所属团队之一（管理员除外）。
- 长期记忆按团队和 Bot 划分权限，跨团队不可见。
- MCP 改用官方 Go SDK（Streamable HTTP），只提供只读工具。
- sandboxd 记录容器所有权并在重启后对账，需要数据库连接和 `WARDEN_SANDBOX_LOCK_PATH`。
- `warden user add` 改为从 `-password-file` 读取密码，默认不覆盖已有账号；密码长度改为 12–72 字节。
- 本机或内网地址上的 OpenAI 兼容服务可不填 `apiKey`。

### 安全

- 执行默认关闭：需显式设置 `WARDEN_EXECUTION_ENABLED=true`，否则审批不签发授权、Worker 不认领任务、网关拒绝工具执行。
- 所有直接派工入口（聊天、REST 建任务、MCP 派工、任务网络、技能、周期任务、值守、Bot 委派）均已关闭，任务只能经审批授权产生。
- 执行授权要求显式非空的步骤白名单，禁止通配和红线工具，有效期 1 分钟到 24 小时，按次消费并防重放。急停同时吊销范围内未完成的授权。
- 批准、撤销授权只接受本人登录会话，API 令牌不能代办；评审人不能是发起人。
- 需求表单中的连接只返回名称和类型。附件原文入库，交给 Bot 和在 Web 查看时遮盖密码、密钥等内容；附件下载带 `nosniff`、沙箱化 CSP 与 `no-store`。
- 凭据代理的管理接口使用独立令牌 `WARDEN_BROKER_ADMIN_TOKEN`，未配置时管理接口返回 404，环境地图只读。
- 模型 API Key 加密存库，接口不回显；模型连通性测试和模型列表写审计，不记录密钥。
- 飞书卡片不含方案正文、目标或凭据；诊断包只记录环境变量是否设置。

### 升级注意

- 升级前备份 PostgreSQL 并验证可恢复；回退程序不会回退数据库。core 启动时自动应用迁移 `009`–`027`，其中本轮新增 `020_request_intake`、`021_execution_plans`、`022_reviewers_notify`、`023_task_live`、`024_sso_multi_team`、`025_environment_map`、`026_rule_presets`、`027_plan_approval_digest`。
- 迁移 024 把每个账号原来的团队迁移为唯一所属团队，原「团队负责人」只对原团队生效。
- 执行默认关闭，升级后需要执行时设置 `WARDEN_EXECUTION_ENABLED=true`。
- 不兼容：模型配置含 API Key 时必须设置 `WARDEN_MODEL_CONFIG_KEY`，否则拒绝保存、core 拒绝启动；已有明文 Key 的数据库先设置密钥再运行 `warden model-config reencrypt`。
- 升级前签发、没有计划摘要的执行授权在到期前继续有效，按原工具清单执行；升级后签发的授权都绑定计划摘要。
- 新增或变化的环境变量：`WARDEN_EXECUTION_ENABLED`、`WARDEN_MODEL_CONFIG_KEY`、`WARDEN_MODEL_CONFIG_POLL_INTERVAL`、`WARDEN_BOOTSTRAP_ADMIN`、`WARDEN_BOOTSTRAP_ADMIN_USERNAME`、`WARDEN_BOOTSTRAP_ADMIN_PASSWORD_FILE`、`WARDEN_IM_ENABLED`/`WARDEN_IM_APP_ID`/`WARDEN_IM_APP_SECRET`/`WARDEN_IM_TENANT`/`WARDEN_IM_ORIGIN`、`WARDEN_MEM0_URL`/`WARDEN_MEM0_TOKEN`/`WARDEN_MEM0_TIMEOUT`/`WARDEN_MEM0_ALLOW_REMOTE`、`WARDEN_SANDBOX_LOCK_PATH`（sandboxd 必填）、`WARDEN_SSO_KEY`、`WARDEN_SSO_SYNC_INTERVAL`、`WARDEN_BROKER_ADMIN_TOKEN`（core 与 broker 取值一致，可选）。Helm 的 core 新增 `WARDEN_BROKER_URL`，网络策略放行 core 到 broker。
- 开启「只允许企业账号登录」会吊销非应急本地账号的 API 令牌，关闭后不会恢复。

## [v0.2.4-preview] - 2026-12-07

### 新增

- 需求评审 API：提交需求（`POST /api/v3/requests`），查看方案及历史版本（`GET /api/v3/plans/{id}`），由同团队独立负责人退回或拒绝，发起人提交修订。
- 缺少目标或环境时进入 `needs_clarification`，没有合格评审人时为 `awaiting_reviewer`，不猜测、不群发待办。
- 提交和决定支持幂等键；每个修订 24 小时有效，旧版本的决定返回 `409`；指派、退回、拒绝写入审计并发送站内通知。

### 变更

- 新增数据库迁移 `008`（需求、方案修订、决定）。此版本的需求评审不能批准执行。

## [v0.2.3-preview.1] - 2026-12-04

### 修复

- Chromium 首次按 `Tab` 时可能跳过「跳到主内容」。

## [v0.2.3-preview] - 2026-12-04

### 新增

- 任务优先的工作台：按需关注、进行中、已结束分组；Bot 目录可按名称、角色、负责人筛选。
- `Ctrl+K` / `⌘K` 搜索页面和 Bot；任务看板可按状态和关键词筛选最近 200 项任务。
- 任务详情直达关联审批；终止待审批任务时同时取消其待处理审批。

### 修复

- 对话发送失败时保留草稿，重复点击不会重复提交。

## [v0.2.2-preview] - 2026-12-04

### 变更

- 重新设计登录页、工作台和管理端：「我的 Bot」同屏显示状态、负责人、信任等级和近期任务；管理总览优先显示待审批和生效中的急停。
- 窄屏导航支持键盘操作，宽表格在区域内横向滚动。

## [v0.2.1-preview] - 2026-12-03

### 新增

- 「Bot 详情 → 影子期」：查看观察窗口、提案、人工处置、匹配率和放行条件；条件满足后仅管理员可放行，放行不提升信任等级。
- 审批中心分别显示策略和审批前检查（Critic）的判定理由，并列出被 Critic 拦截的记录。

## [v0.2.0-preview] - 2026-12-03

### 新增

- 并行与接力任务、值守规则（去重与限流）、晨报，以及可暂停/恢复的周期巡检。
- Charter 审批绑定版本和评测证据；同一版本连续两次变更验证失败会自动降级。
- 首次激活、切换版本或回滚会开启 7 天影子期；审批前检查会拒绝缺少回滚措施等不合格提案。
- 只读技能：从已完成任务中提议技能，审核后按批准的步骤派工（最多 8 步）。

### 变更

- 新增数据库迁移 `004`–`007`。

[Unreleased]: https://github.com/yangguangdijia/Warden/compare/v0.3.0-preview...HEAD
[v0.3.0-preview]: https://github.com/yangguangdijia/Warden/compare/v0.2.4-preview...v0.3.0-preview
[v0.2.4-preview]: https://github.com/yangguangdijia/Warden/compare/v0.2.3-preview.1...v0.2.4-preview
[v0.2.3-preview.1]: https://github.com/yangguangdijia/Warden/compare/v0.2.3-preview...v0.2.3-preview.1
[v0.2.3-preview]: https://github.com/yangguangdijia/Warden/compare/v0.2.2-preview...v0.2.3-preview
[v0.2.2-preview]: https://github.com/yangguangdijia/Warden/compare/v0.2.1-preview...v0.2.2-preview
[v0.2.1-preview]: https://github.com/yangguangdijia/Warden/compare/v0.2.0-preview...v0.2.1-preview
[v0.2.0-preview]: https://github.com/yangguangdijia/Warden/releases/tag/v0.2.0-preview
