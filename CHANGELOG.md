# 更新日志

本文件记录 Warden 面向使用者的变更，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。升级前请备份 PostgreSQL 并验证可恢复；回退程序不会回退数据库迁移。

## [Unreleased]

### 新增

- 企业账号登录（OpenID Connect，授权码 + PKCE）：管理端「系统 → 身份接入」配置身份服务地址、应用 ID 与密钥（`WARDEN_SSO_KEY` 加密保存，不回显）、测试连接；登录页新增「企业账号登录」按钮，失败原因以中文提示。首次登录可自动开通（默认普通成员），可按邮箱域与必需组限制；组映射到团队、团队负责人或平台角色，每次登录按组同步并保留手动授予的部分（最后一名管理员不会被同步降级）。可开启「只允许企业账号登录」，至少保留一个管理员应急账号，其余平台账号的会话立即失效、API 令牌吊销，开启期间不能再为它们签发令牌。由组映射得到的团队随组增减，手动添加的团队不受影响。新增「标记离职」与「停用离职与长期未登录账号」（预览后执行，或按 `WARDEN_SSO_SYNC_INTERVAL` 定时执行），停用时收回会话、令牌与执行授权。全部操作写审计。SCIM 尚未实现（`/scim/v2/` 返回 501）。接口：`GET /api/sso/status`、`GET /auth/sso/login`、`GET /auth/sso/callback`、`GET|PUT /api/admin/sso`、`POST /api/admin/sso/test`、`POST /api/admin/sso/mappings`、`DELETE /api/admin/sso/mappings/{id}`、`GET|POST /api/admin/sso/sync`、`POST /api/admin/users/{id}/departed`。迁移 `024_sso_multi_team.sql`。
- 一人多团队：账号可属于多个团队，可见所属各团队的 Bot、任务与方案；团队负责人按团队设置，只对所领团队生效。用户接口与 `/api/me` 新增 `teams`（`/api/me` 另有 `leadTeams`），旧的 `team` 字段保留为主团队；升级时自动迁移原团队与负责人。用户管理页支持编辑多个团队与负责人、标记离职。
- Web 管理端重新设计（清单优先）：默认进入「我的待办」，统一列出待本人处理的方案审阅、审批、记忆候选和执行回执，右侧详情可直接批准、驳回或收录，等待列显示等待时长或剩余时限；侧栏分组导航、顶栏急停状态与快速跳转，窄屏为抽屉导航。总览「最近活动」显示中文动作名与用户名/Bot 名；模型页接入厂商预置、协议与高级设置、测试连接和获取模型列表；用户管理支持「团队负责人」角色；沙箱页列出隔离沙箱并可二次确认后清除（`/api/sandboxes` 返回 `quarantined`、`quarantine_reason`、`quarantined_at`）。浏览器测试同步新界面。
- 沙箱卷身份核验失败自动隔离：预热池领用核验失败时，该预热实例标记为 `quarantined`（写审计 `sandbox.volume.identity_mismatch`，带原因），保留可疑卷用于取证并停止其容器，随后为本次请求透明新建一个全新沙箱（新 nonce、新卷，每请求最多重建 1 次，新建失败走创建失败清理）；同一任务幂等重领核验失败时不替换沙箱，隔离后返回 409 `sandbox_quarantined`，网关将该沙箱记为失败（`destroy_reason=quarantined`），由上层决定失败或重新审批。对账报告新增 `QuarantinedClaims` 与 `Quarantined` 列表；新增 `POST /api/sandboxes/{id}/purge`（仅 admin/security，需 `confirm=true`，写审计）在管理员确认后释放隔离资源。领用核验改为按 ID 查询单个容器，不再列出全部容器。新增迁移 `019_sandbox_quarantine.sql`。
- 执行授权闭环：独立评审人批准方案后，在同一事务内签发执行授权（ExecutionGrant）并创建任务；授权绑定方案版本、摘要、Bot 版本、步骤白名单、目标范围、有效期和执行次数。
- 执行授权的查询与撤销接口：`GET /api/v3/grants/{id}`、`POST /api/v3/grants/{id}/revoke`。
- 需求评审支持批准；Web 新增方案审阅页，可查看待审方案、从通知打开精确修订版本并批准、退回或拒绝。
- 治理中心：集中查看可见 Bot 的 Charter、影子期、MCP 工具边界并校验审计链。
- 模型网关管理：在管理端查看和修改模型供应商配置（不回显 API Key），按 Bot 设置月度预算（人民币）；任务创建时冻结模型配置，可用 `WARDEN_MODEL_CONFIG_KEY` 加密存库配置。
- 请求追踪：所有 HTTP 请求携带 `X-Trace-Id`，审计与任务事件自动关联；`GET /api/traces?trace_id=...` 按时间回溯。任务结束时写入一次终止回执。
- `warden doctor` 环境体检和 `warden support-bundle` 脱敏诊断包。
- 长期记忆治理：记忆候选需审核后生效，支持按范围召回、冲突替代、到期清理、遗忘（擦除正文并保留墓碑）和墓碑导出/重放。
- 可选 Mem0 召回：配置 `WARDEN_MEM0_URL` 后使用自托管 Mem0 做语义召回，结果与 Warden 中有效记忆求交；侧车异常时自动降级为空结果。
- 可选飞书通知（官方 Go SDK）：向明确授权的群发送方案待审卡片，默认关闭。
- 生产部署资产：systemd 单元与安装指南、Helm Chart 与网络隔离策略、PostgreSQL 备份/校验/恢复/回退脚本及运行手册。
- 内置管理员：首次启动自动创建 `admin`，初始密码写入数据目录文件，首次登录强制修改。
- Web 用户管理：创建账号、分配角色（admin/security/auditor）、团队与资源范围、禁用账号、重置密码；CLI 新增 `warden user reset-password`、`warden user disable`。

- 任务终态回执：任务完成、失败或停止时发送站内通知；启用飞书且发起人有已批准的目的地时，同时发送只含状态和跳转链接的飞书卡片。投递失败自动退避重试，结果不确定时不重发、留待核对。
- `warden model-config reencrypt`：把数据库中明文保存的模型 API Key 加密。
- 模型网关多协议：除 OpenAI 兼容接口外，原生支持 Anthropic Messages、Google Gemini、Azure OpenAI 和 Ollama（`protocol`、`apiVersion`、`deployment`、`headers` 字段，`WARDEN_MODELS` 同样适用，旧配置默认 `openai`）；新增厂商预置 `GET /api/models/presets`、连通性测试 `POST /api/models/test` 与模型列表 `POST /api/models/list`，均不回显 API Key；`warden doctor` 按协议探测。
- 模型配置多实例同步：配置更新后其他 core 实例约 5 秒内切换到新版本（`WARDEN_MODEL_CONFIG_POLL_INTERVAL` 可调）。
- 变更步骤失败后可在同一执行授权下有限重试：每个变更步骤最多首次执行 1 次 + 重试 2 次（批准时可用授权选项 `maxStepRetries` 调整为 0–5）。只有上一次执行被明确记录为失败才允许重试；超时或未回报等结果未知的情况不自动重试，需人工核查；步骤成功后不再允许执行。重试仍做完整的授权校验（撤销、过期、急停、范围、摘要）并计入最大执行次数，审计记录每次重试的序号。升级前签发的授权保持只执行一次。
- 新增「团队负责人」角色（`lead`）：只对所属团队生效，可审核、驳回和遗忘本团队范围的记忆，并可查看本团队全部 Bot 与任务；不能管理用户、解除急停或修改模型配置。Web 用户管理和 `warden user add -roles lead -team ...` 均可分配，团队负责人必须填写所属团队。
- `warden doctor` 新增管理员账号与模型密钥检查，迁移不一致时列出缺失和未知的迁移。
- 沙箱页「隔离的沙箱」同时列出预热池中被隔离、尚未分配沙箱 ID 的容器（容器 UID、镜像、原因、隔离时间），可按容器 UID 清除；`GET /api/sandboxes` 新增只读字段 `warmQuarantined`，仅 admin/security/auditor 可见。清除仍需 admin/security、`confirm=true`，审计目标为 `container:<UID>`。
- 任务详情新增「授权步骤执行记录」：按执行授权列出每个变更步骤的每次尝试（「步骤 X：第 N 次 / 最多 M 次」及结果、时间），方案审阅页的关联任务摘要同步显示；数据随 `GET /api/tasks/{id}` 的 `grantSteps` 返回，可见性与任务一致。

### 变更

- 申请 Bot 时选择的团队必须是申请人所属团队之一（管理员除外），否则返回 400（`field=team`）；所属多个团队的用户在申请表中可选择归属团队。
- **不兼容**：模型配置含 API Key 时必须设置 `WARDEN_MODEL_CONFIG_KEY`，否则拒绝保存、core 拒绝启动；已有明文 Key 的数据库需先设置密钥并运行 `warden model-config reencrypt`。
- 执行授权：同一幂等键重放时授权选项不同返回 409；变更类工具调用每个步骤只能执行一次，失败后需重新审批；只读调用在有效期内可重复且不计次数；摘要改用规范化 JSON。
- 长期记忆按团队和 Bot 划分权限：团队成员可读本团队记忆，Bot 负责人可审核和遗忘该 Bot 的记忆，跨团队不可见。
- 沙箱创建失败时自动回收已建的容器和卷；领用和接管前核验卷归属，不匹配则拒绝。
- MCP 不再注册已停用的派工工具；审批列表的可见范围与 Web 一致。
- MCP 改用官方 Go SDK（Streamable HTTP），每次请求重新认证，会话绑定用户，空闲 30 分钟过期；只提供只读工具。
- 沙箱改为可替换的提供方接口，sandboxd 记录容器所有权并在重启后对账，无法确认归属的资源隔离而不是猜测回收；sandboxd 现在需要数据库连接和 `WARDEN_SANDBOX_LOCK_PATH`。
- 旧的聊天、Bot 门户、晨报和技能入口统一转到整案指挥台。
- `warden user add` 改为从 `-password-file` 读取密码，默认不覆盖已有账号（需 `-update`）；密码长度要求改为 12–72 字节。
- 新增数据库迁移 `009`–`015`（执行授权、沙箱所有权、模型配置与预算、记忆治理、飞书通知、用户管理），core 启动时自动应用。
- 执行授权未显式指定 `maxExecutions` 时，默认值改为「只读步骤数 + 变更步骤数 ×（1 + `maxStepRetries`）」（上限 64），此前默认等于白名单步骤数，导致默认授权下变更步骤失败后实际无法重试；显式指定时仍按用户值。派生默认值不进入授权选项摘要，已有批准记录的幂等重放不受影响。
- 本机或内网地址（`localhost`、`127.0.0.0/8`、`10/8`、`172.16/12`、`192.168/16`、`*.svc`、`*.cluster.local`）上的 OpenAI 兼容服务（vLLM、LM Studio 等）可不填 `apiKey`；公网地址仍须填写。预设说明相应更新。
- 方案审阅页「方案入口」改为与其他页一致的表单样式（方案 ID、修订号同行，通知链接列在下方）。
- 总览「最近活动」与审计页中的记忆目标显示记忆键名（按记忆或记忆候选 ID 解析，取不到时显示截短 ID）；`GET /api/audit` 新增 `targetNames`。
- 保存模型配置时，未填 `apiKey` 且未设置 `keepApiKey` 的条目按清空密钥保存，不再静默沿用旧密钥（此前本地 OpenAI 兼容地址会被自动沿用）；Web 模型表单在已配置密钥时新增「清除已保存的密钥」选项，留空且不勾选即为保留。
- 说明（行为未变）：重放审批决定时，若原决定未指定 `maxExecutions`，而重放请求显式指定了恰好等于派生默认值的 `maxExecutions`，两者的授权选项摘要不同，仍返回 409；反之亦然。需要重放时请保持与原请求相同的写法（都不指定或都显式指定）。迁移 016 之前的旧决定按已签发授权比对，显式值等于实际值即视为一致。

### 安全

- 执行默认关闭：需显式设置 `WARDEN_EXECUTION_ENABLED=true`，否则审批不签发授权、Worker 不认领任务、网关拒绝工具执行。
- 所有直接派工入口（聊天、REST 建任务、MCP `dispatch_mission`/`delegate_task`、任务网络、技能、周期任务、值守、Bot 委派）均已关闭，任务只能经审批授权产生。
- 执行授权要求显式非空步骤白名单，禁止通配和红线工具，有效期 1 分钟–24 小时，按次消费并防重放；授权终态不可逆。
- 急停同时吊销范围内未完成的执行授权，解除急停后需重新审批。
- 批准、撤销授权等决定只接受本人登录会话，API 令牌不能代办；评审人不能是发起人。
- 飞书卡片不含方案正文、目标或凭据；发送结果不确定时不自动重发。
- 诊断包只记录环境变量是否设置，不含值。
- 保存模型配置时，未填 `apiKey` 只在名称、协议和地址（忽略末尾 `/`）都与已存配置一致时沿用旧密钥（与 `/api/models/test` 借用规则一致），否则返回 400 `key_required` 要求重新填写；`ollama` 协议不沿用任何旧密钥。
- `/api/models/test` 与 `/api/models/list` 写审计（`model.test` / `model.list`），记录供应商名、协议与结果（ok/failed），不记录 API Key、请求头的值或供应商报错正文。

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

[Unreleased]: https://github.com/yangguangdijia/Warden/compare/v0.2.4-preview...HEAD
[v0.2.4-preview]: https://github.com/yangguangdijia/Warden/compare/v0.2.3-preview.1...v0.2.4-preview
[v0.2.3-preview.1]: https://github.com/yangguangdijia/Warden/compare/v0.2.3-preview...v0.2.3-preview.1
[v0.2.3-preview]: https://github.com/yangguangdijia/Warden/compare/v0.2.2-preview...v0.2.3-preview
[v0.2.2-preview]: https://github.com/yangguangdijia/Warden/compare/v0.2.1-preview...v0.2.2-preview
[v0.2.1-preview]: https://github.com/yangguangdijia/Warden/compare/v0.2.0-preview...v0.2.1-preview
[v0.2.0-preview]: https://github.com/yangguangdijia/Warden/releases/tag/v0.2.0-preview
