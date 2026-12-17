# Warden

**受治理的 AI 运维 Agent 执行控制面。** Bot 只能在审批签发的授权范围内执行；凭据由凭据代理保管，不交给模型；急停和审计哈希链兜底。

![Warden 工作台（模拟数据）](docs/images/workbench.png)

## 核心能力

- **先审后执行**：需求和方案单独评审、可修订；独立评审人批准后才签发执行授权（ExecutionGrant），授权绑定方案版本、摘要、Bot 版本、工具步骤白名单、目标范围、有效期和次数。
- **默认不提权**：每个 Bot 有负责人、信任等级和版本化权限清单（Charter）；新版本先进入影子期，只能读取和提出变更提案。
- **凭据不落到模型**：凭据代理加密保存连接密钥，按任务签发限范围、限时的租约；模型只提出意图，工具调用经网关逐次校验。
- **急停与审计**：可按全局、团队或 Bot 急停，并同时吊销作用域内的执行授权；所有关键操作写入可校验的审计哈希链，支持按 trace 回溯。
- **隔离执行**：需要运行代码时在 S1 Docker 沙箱中执行；工作卷身份核验失败的沙箱被隔离保留取证，管理员或安全人员在「沙箱」页确认后清除。
- **模型与成本可控**：接入 OpenAI 兼容模型，按档位路由、限流，按 Bot 设置月度预算；未配置时使用内置离线模型。
- **可接入**：REST、Webhook、只读 MCP 观察；可选飞书通知、可选 Mem0 记忆召回。
- **Web 管理端**：清单优先的界面，登录后默认进入「我的待办」，把需要本人处理的方案审阅、审批、记忆候选和执行回执汇成一张列表，点开在右侧详情直接处理；左侧导航按工作台、执行、治理、系统分组，顶栏显示急停状态，`Ctrl K` 快速跳转。窄屏下导航收为抽屉。

## 快速开始

用内置 `lab` 模拟 Kubernetes 和 Prometheus，**不需要模型 API Key，也不连接真实集群**。需要 Git 和支持 `--wait` 的 Docker Compose v2。

```bash
git clone https://github.com/yangguangdijia/Warden.git && cd Warden
(umask 077; cp -n deploy/.env.example deploy/.env)
```

编辑 `deploy/.env`，把所有 `change-me` 换成各不相同的随机值（`openssl rand -hex 32`）。试用时保留 `WARDEN_MODELS=` 和 `WARDEN_SECURE_COOKIE=false`。

```bash
wcompose() { docker compose --env-file deploy/.env -f deploy/compose.yml "$@"; }
wcompose build core
wcompose --profile lab up -d --wait core gateway broker lab
curl -fsS http://127.0.0.1:8080/healthz          # {"ok":true}
```

**首次登录。** core 首次启动时若没有任何用户，会自动创建管理员 `admin`，随机密码写入数据目录，日志里只打印文件路径：

```bash
wcompose exec core cat /var/lib/warden/initial-admin-password
```

打开 <http://127.0.0.1:8080/>，用 `admin` 登录。首次登录必须修改密码，改完后该文件自动删除。之后在「管理端 → 用户管理」创建账号并分配角色。

**注册模拟连接**（凭据从环境变量读入，不出现在命令行参数里）：

```bash
wcompose --profile lab exec -T lab sh -c 'printf "%s\n" "$WARDEN_LAB_TOKEN"' |
  wcompose exec -T broker sh -ec 'IFS= read -r WARDEN_LAB_TOKEN; export WARDEN_LAB_TOKEN
    exec warden connection add -name lab -kind k8s -endpoint http://lab:9090 -secret-env WARDEN_LAB_TOKEN'
wcompose exec -T broker warden connection add -name lab-prometheus -kind prometheus -endpoint http://lab:9090
```

停止试用：`wcompose --profile lab down`（不加 `-v` 则保留数据库卷）。

## 部署方式

| 方式 | 适用场景 | 文档 |
| --- | --- | --- |
| Docker Compose | 单机试用、团队内部环境 | [deploy/compose.yml](deploy/compose.yml)、[.env 示例](deploy/.env.example) |
| Go 二进制 + PostgreSQL 17 | 已有进程托管和数据库 | `go build ./cmd/warden`，分别运行 `core`、`gateway`、`broker`（Web 已内嵌） |
| systemd | Linux 主机 | [deploy/systemd](deploy/systemd/README.md) |
| Helm | Kubernetes | [deploy/helm/warden](deploy/helm/warden/) |

备份、恢复与回退见 [运行手册](deploy/RUNBOOK.md)。升级前请备份 PostgreSQL 并试恢复，保留旧镜像和 `WARDEN_BROKER_KEY`；回退程序不会回退数据库。

只在回环地址或私网暴露 Web，生产环境放在 HTTPS 反向代理后并设置 `WARDEN_SECURE_COOKIE=true`。PostgreSQL、gateway、broker、sandboxd 都不应对外发布。

S1 沙箱需要在专用 Linux 主机上运行 `sandboxd`：填写 `DOCKER_GID`（`stat -c %g /var/run/docker.sock`），执行 `wcompose --profile build build` 后 `wcompose up -d --wait`。sandboxd 可访问 Docker 套接字，等同宿主机权限；连接同一 Docker Engine 的所有 sandboxd 必须共享同一个 `WARDEN_SANDBOX_LOCK_PATH` 锁文件。

**体检与诊断**：`warden doctor [-json] [-probe-models]` 检查数据库、迁移、审计链、Broker 密钥、Docker 套接字和模型配置，失败时返回非零。`warden support-bundle -out support.tar.gz` 生成脱敏诊断包（只记录环境变量是否设置，不含值；分享前仍应检查）。

## 架构

```text
Web / REST / Webhook / MCP
        │
      core ── PostgreSQL（任务、审批、授权、审计）
        │  ├─ 模型网关 → OpenAI 兼容模型（可选）
        │  ├─ Mem0 侧车（可选，记忆召回）
        │  └─ 飞书（可选，方案通知）
        ▼
     gateway（权限、授权、红线、急停校验）
        ├─→ broker（凭据代理）→ Kubernetes / Prometheus / Git
        └─→ sandboxd（S1 Docker 沙箱）
```

- **core**：Web 工作台、需求评审与审批、任务调度、模型网关。
- **gateway**：每次工具调用都按「Charter ∩ Bot 负责人 ∩ 请求人 ∩ 执行授权」校验范围和步骤。
- **broker**：保存加密的连接密钥，按任务签发短期租约。
- **sandboxd**：管理隔离容器的创建、回收和对账。

详见 [架构文档](docs/architecture.md)。

## 安全模型

- **执行默认关闭**：未设置 `WARDEN_EXECUTION_ENABLED=true` 时，审批不会签发授权，Worker 不认领任务，网关拒绝工具执行。
- **只有一条执行路径**：任务必须由「批准 → 签发授权 → 入队」在同一事务内产生；聊天、MCP、周期任务、值守、技能、委派等入口都不能绕过审批直接派工。
- **授权最小化**：步骤白名单必须显式且非空，禁止通配和红线工具；有效期 1 分钟–24 小时；按次数消费并防重放。
- **人做决定**：评审人不能是发起人，批准、拒绝、撤销授权只能用本人登录会话，API 令牌不能代办。
- **急停**：急停同时吊销范围内未完成的授权；解除急停不会恢复已吊销的授权，需重新审批。
- **通知不泄露内容**：飞书卡片不含方案正文、目标或凭据，决定仍须回到 Web。

更多见 [安全边界](docs/security.md)、[影子期与审批前检查](docs/shadow-critic.md)。

## 配置

主要环境变量（完整示例见 [deploy/.env.example](deploy/.env.example)、[systemd 示例](deploy/systemd/warden.env.example)）：

| 变量 | 用于 | 说明 |
| --- | --- | --- |
| `WARDEN_DATABASE_URL` | 全部 | PostgreSQL 连接串（必填）；core 启动时自动迁移 |
| `WARDEN_GATEWAY_TOKEN` / `WARDEN_BROKER_TOKEN` / `WARDEN_SANDBOXD_TOKEN` | 服务间 | 各自独立的 Bearer 令牌（必填） |
| `WARDEN_GATEWAY_URL` / `WARDEN_BROKER_URL` / `WARDEN_SANDBOXD_URL` | core / gateway | 下游服务地址 |
| `WARDEN_CORE_ADDR` 等 `*_ADDR` | 各服务 | 监听地址，默认 `:8080`–`:8083` |
| `WARDEN_BROKER_KEY` | broker | 连接密钥加密主密钥，≥32 字符，丢失后无法解密已存凭据 |
| `WARDEN_EXECUTION_ENABLED` | core / gateway | 执行总开关，默认 `false` |
| `WARDEN_SECURE_COOKIE` | core | HTTPS 部署时设为 `true` |
| `WARDEN_MODELS` | core | 模型列表（JSON，见下文「支持的模型厂商」）；留空使用离线模型。也可在管理端修改 |
| `WARDEN_MODEL_CONFIG_KEY` | core | Base64 编码的 32 字节密钥，加密存库的模型 API Key；配置了带 Key 的模型时必填，丢失后 core 无法启动 |
| `WARDEN_WORKERS` | core | 任务 Worker 数，默认 2 |
| `WARDEN_DATA_DIR` | core | 数据目录，默认 `/var/lib/warden` |
| `WARDEN_BOOTSTRAP_ADMIN` | core | 设为 `false` 关闭首次启动自动建管理员 |
| `WARDEN_BOOTSTRAP_ADMIN_USERNAME` | core | 初始管理员用户名，默认 `admin` |
| `WARDEN_BOOTSTRAP_ADMIN_PASSWORD_FILE` | core | 从文件读取初始管理员密码；不设则随机生成，写入 `$WARDEN_DATA_DIR/initial-admin-password`（0600） |
| `WARDEN_IM_ENABLED`、`WARDEN_IM_APP_ID`、`WARDEN_IM_APP_SECRET`、`WARDEN_IM_TENANT`、`WARDEN_IM_ORIGIN` | core | 飞书通知，默认关闭；`WARDEN_IM_ORIGIN` 为 Web 的可信 HTTPS 地址 |
| `WARDEN_MEM0_URL`、`WARDEN_MEM0_TOKEN`、`WARDEN_MEM0_TIMEOUT` | core | 可选 Mem0 侧车；需自备经审核、按 digest 固定的镜像 |
| `WARDEN_SSO_KEY` | core | Base64 编码的 32 字节密钥，加密存库的企业身份服务应用密钥；不设时沿用 `WARDEN_MODEL_CONFIG_KEY` |
| `WARDEN_SSO_SYNC_INTERVAL` | core | 自动停用离职/长期未登录账号的检查间隔，默认 `24h`；`0` 关闭定时检查（仍需在「身份接入」开启自动停用） |
| `WARDEN_SANDBOX_LOCK_PATH`、`WARDEN_SANDBOX_IMAGES`、`WARDEN_DOCKER_SOCKET` | sandboxd | 宿主机锁文件、允许的沙箱镜像、Docker 套接字 |

### 支持的模型厂商

每个模型条目用 `protocol` 选择接口格式（缺省 `openai`，旧配置无需修改）。模型名只是建议，可填任意模型 ID；价格（元/百万 token）由你按合同填写。管理端「模型」页提供厂商预置、协议与高级设置（API 版本、部署名、附加请求头）、连通性测试和「获取模型列表」；编辑已有供应商时 API Key 可留空，测试会在协议和接口地址未改动时使用已保存的密钥。

| protocol | 厂商 | 默认 baseURL | 说明 |
| --- | --- | --- | --- |
| `openai` | OpenAI、DeepSeek、通义千问（百炼兼容模式）、智谱 GLM、Kimi、豆包（火山方舟）、MiniMax、百川、零一万物、硅基流动、OpenRouter、xAI、Mistral、Groq、vLLM、LM Studio 等 | 如 `https://api.openai.com/v1` | `Authorization: Bearer` |
| `anthropic` | Anthropic Claude | `https://api.anthropic.com/v1` | `x-api-key`；`apiVersion` 可覆盖 `anthropic-version` |
| `gemini` | Google Gemini | `https://generativelanguage.googleapis.com/v1beta` | `x-goog-api-key` 请求头（不放 URL） |
| `azure` | Azure OpenAI | `https://<资源名>.openai.azure.com` | 必填 `deployment`、`apiVersion`；`api-key` 请求头 |
| `ollama` | Ollama 本地 | `http://localhost:11434` | 可不填 apiKey |

可选 `headers` 添加额外请求头（如 OpenRouter 的 `HTTP-Referer`），不能覆盖鉴权头，也不要在其中放密钥（会在管理端显示）。多厂商示例：

```json
[
  {"name":"deepseek","protocol":"openai","baseURL":"https://api.deepseek.com/v1","apiKey":"sk-...","model":"deepseek-chat","tier":"small","priceIn":2,"priceOut":8,"rpm":60},
  {"name":"claude","protocol":"anthropic","baseURL":"https://api.anthropic.com/v1","apiKey":"sk-ant-...","model":"claude-sonnet-4-5","tier":"large"},
  {"name":"gemini","protocol":"gemini","baseURL":"https://generativelanguage.googleapis.com/v1beta","apiKey":"AIza...","model":"gemini-2.5-flash","tier":"medium"},
  {"name":"azure-4o","protocol":"azure","baseURL":"https://contoso.openai.azure.com","apiKey":"...","model":"gpt-4o","deployment":"gpt-4o-prod","apiVersion":"2024-10-21","tier":"medium"},
  {"name":"local","protocol":"ollama","baseURL":"http://localhost:11434","model":"qwen2.5","tier":"small"}
]
```

厂商未返回 token 用量时，按请求字节上限估算计费并在响应中标记 `usageEstimated`。

### 用户与令牌

管理员在 Web「管理端 → 用户管理」创建账号、分配角色（`admin` / `security` / `auditor` / `lead` 团队负责人）、团队与资源范围，禁用账号或重置密码（临时密码只显示一次，下次登录强制修改）。密码长度 12–72 字节。命令行等价操作：

```bash
warden user add -username alice -password-file ./pw [-roles admin,security] [-team sre] [-update]   # 默认不覆盖已有账号
warden user reset-password -username alice
warden user disable -username alice
warden token -username alice [-name mcp] [-days 90]      # 为 MCP / 自动化客户端签发 API 令牌
warden connection add -name n -kind k8s|prometheus|git -endpoint URL [-secret-env VAR]
```

MCP 客户端（Streamable HTTP）连接 `http://<host>/mcp`，使用 `Authorization: Bearer <token>`；只提供按账号权限过滤的只读工具。

### 多团队与团队负责人

一个账号可以属于多个团队：在「用户管理 → 编辑」里添加多个团队，并按团队勾选「负责人」。成员能看到所属各团队的 Bot、任务与方案；团队负责人只对勾选的团队生效（如审核该团队记忆）。「主团队」是申请 Bot 时默认归属的团队；申请时只能选择自己所属的团队，管理员不受此限制。升级时旧数据自动迁移：原来的团队成为唯一团队，原「团队负责人」只对原团队生效。

### 企业账号登录（SSO）

Warden 支持标准 OpenID Connect（授权码 + PKCE）。管理员在「系统 → 身份接入」中配置：

1. 在企业身份服务中创建一个网页应用，回调地址填页面上显示的地址（形如 `https://warden.example.com/auth/sso/callback`；反向代理后请在「回调地址」中填写外部地址）。
2. 填写身份服务地址（Issuer）、应用 ID、应用密钥（加密保存，不回显），点「测试连接」确认可以读取身份服务信息，再勾选启用。
3. 「组映射」把身份服务中的组映射到团队（可设为该团队负责人）或平台角色（管理员、安全、审计）。每次企业账号登录都会按组重新计算：由组映射得到的团队随组增减，人离开某组后对应团队被移除，重新加入后恢复；管理员在用户页手动添加的团队和角色不受同步影响。组映射可以授予管理员，保存时界面会要求再次确认。
4. 可限制允许的邮箱域、必须属于的组；首次登录自动开通的账号默认是普通成员。
5. 「只允许企业账号登录」开启时须指定至少一个有密码的管理员作为应急账号，其余平台账号立即退出、不能再用密码登录，它们的 API 令牌同时吊销，开启期间也不能再为它们签发令牌（写审计 `sso.local_tokens_revoke`）。应急账号与企业账号的令牌不受影响。关闭该选项后已吊销的令牌不会恢复，需要时重新签发。
6. 用户页可「标记离职」（立即停用并收回会话、令牌与其申请的执行授权）；「停用离职与长期未登录账号」可先预览再执行，也可开启定时自动停用。目前不从身份服务拉取离职名单，SCIM 尚未实现（`/scim/v2/` 返回 501）。

常见身份服务的填写方式如下。这些写法未在真实环境连通验证，以各厂商最新文档为准。

| 身份服务 | Issuer | 组字段 | 说明 |
| --- | --- | --- | --- |
| Keycloak | `https://<host>/realms/<realm>` | `groups`（需在客户端加 Group Membership 映射器，关闭 Full group path）或 `realm_access.roles` | 客户端类型 OpenID Connect，开启 Client authentication 与 Standard flow |
| Azure AD / Entra ID | `https://login.microsoftonline.com/<租户ID>/v2.0` | `groups`（在应用的「令牌配置」中添加组声明，值为组的对象 ID） | 用户名字段建议填 `preferred_username`；权限范围 `openid profile email` |
| 飞书 | 需通过支持 OIDC 的身份网关接入（如飞书 IDaaS 的 OIDC 应用，或 Keycloak 身份代理） | 以网关输出的字段为准 | 飞书开放平台网页登录不是标准 OIDC，不能直接填写 |
| 企业微信 | 同上，需经 OIDC 身份网关接入 | 以网关输出的字段为准 | 企业微信网页授权不是标准 OIDC |

字段名可用点号读取嵌套声明（如 `realm_access.roles`）。ID 令牌缺少用户名、邮箱或组字段时会再向身份服务的用户信息接口读取。

## 文档

[架构](docs/architecture.md) · [安全边界](docs/security.md) · [影子期与审批前检查](docs/shadow-critic.md) · [技能](docs/skills.md) · [运行手册](deploy/RUNBOOK.md) · [设计文档](docs/design/warden-design-v2.md) · [更新日志](CHANGELOG.md)

## 开发

需要 Go 1.26。

```bash
go build ./...
go test ./...
# 数据库集成测试：指向可丢弃、可创建 schema 的 PostgreSQL 17 实例
WARDEN_TEST_DATABASE_URL=postgres://... go test ./... -count=1
```

未设置 `WARDEN_TEST_DATABASE_URL` 时数据库用例会跳过。浏览器回归：`python -m unittest discover -s test/browser -v`（需要 Playwright 和 Chromium）。
