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
- **环境地图**：只读接入星枢、Kubernetes、Prometheus 和 Git，把资源和依赖关系整理成可确认的地图，按业务系统和环境筛选。
- **可接入**：REST、Webhook、只读 MCP 观察；可选飞书通知、可选 Mem0 记忆召回。
- **Web 管理端**：清单优先的界面，登录后默认进入「我的待办」，把需要本人处理的方案审阅、审批、记忆候选和执行回执汇成一张列表，点开在右侧详情直接处理；左侧导航按工作台、执行、治理、环境、系统分组，顶栏显示急停状态，`Ctrl K` 快速跳转。窄屏下导航收为抽屉。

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
| `WARDEN_BROKER_ADMIN_TOKEN` | core / broker | 凭据代理管理接口令牌，供环境地图登记连接和扫描；两边取值一致且与 `WARDEN_BROKER_TOKEN` 不同；留空则环境地图只读 |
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

### 环境地图

环境地图记录 Bot 可能操作的对象：集群、命名空间、工作负载、服务、入口、主机、数据库、代码仓库和监控对象，以及它们之间的运行、依赖、暴露、监控和部署关系。

**启用管理令牌。** 生成一个随机值（`openssl rand -hex 32`），同时配置给 core 和 broker 的 `WARDEN_BROKER_ADMIN_TOKEN`，不要与 `WARDEN_BROKER_TOKEN` 相同。Compose 写在 `deploy/.env`；Helm 在 `secrets.existingSecret` 指向的 Secret 中加入同名键（可选键，缺省时不影响启动）；systemd 写在 `/etc/warden/warden.env`。未配置时可以浏览已有数据，但不能登记数据源或扫描。

**接入环境。** 管理员或安全人员在侧栏「环境 → 接入环境」选择数据源，推荐先接入星枢，它会一并带出纳管的集群、主机、监控数据源和资产树里的业务系统与环境；也可以直连 Kubernetes、Prometheus 或 Git。请使用只读凭据：向导会检测连通性，并提示凭据是否带写权限。凭据交给凭据代理加密保存，发现过程只做读取。登记后执行首次扫描，并可设置 1 小时到 7 天的定期重扫。

**确认与维护。** 扫描结果先是「待确认」，管理员或安全人员确认后，团队成员才能看到本团队负责或在自己资源范围内的资源；审计员可查看全部。之后的重扫若发现属性变化、新增或消失，会列在「待确认变化」中，确认后才生效。业务系统、环境、负责团队和重要级别只能人工填写，扫描不会改动；某数据源自动发现的关系在重扫时整体更新，人工录入的关系保留。

**作为任务目标。** 直连 Kubernetes 的集群可以作为任务目标。只从星枢发现的集群也能选中，但没有直连凭据，标为「不可执行」，工具无法直接对其执行。

拓扑页点选节点查看详情、关系和变化记录，可调整邻居层数，按名称高亮，滚轮缩放、拖动平移。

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
