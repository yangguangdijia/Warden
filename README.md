# Warden

**给 SRE 和平台团队的可控 AI 运维工作台。**

把排障、巡检和代码复核交给有明确权限的 Bot。值班人员能看到结论和证据；涉及变更时，审批人能先核对目标、影响和回滚措施，再决定是否放行。

[本地试用](#本地试用) · [云机部署](#云机部署) · [架构与边界](#架构与边界) · [v0.2.3-preview.1 发布说明](docs/releases/v0.2.3-preview.1.md)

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

## 可选 Mem0 召回

默认关闭。配置 `WARDEN_MEM0_URL` 后，仅带 `q` 的记忆召回使用 Mem0；不带 `q` 或未配置 URL 时继续使用 Warden PostgreSQL 召回。`WARDEN_MEM0_TOKEN` 可设置 Bearer 令牌，`WARDEN_MEM0_TIMEOUT` 默认为 `3s`。scope ACL 不变，Mem0 排序结果必须与 Warden 当前有效记忆的 ID 和内容哈希相交；侧车异常返回空结果和 `recallDisabled`，不会回退放宽权限。

`deploy/compose.yml` 的 `mem0` profile 仅连接内部 `control` 网络，并关闭遥测和外部 API 密钥。占位镜像不可运行，部署者必须设置经过审核且以 digest 固定的 `MEM0_IMAGE`，另行配置内部本地 LLM、embedder 和向量存储（例如 pgvector）；这些依赖不由此 Compose 文件提供。应用不会自动索引或删除侧车数据，须由可信的外部索引过程使用 Mem0 自托管 REST API 和 Warden ID/内容哈希元数据进行同步。侧车可能保留旧数据，Warden 的权威过滤防止它们被召回，但不保证侧车物理删除。

本机无 Docker，未验收真实 Mem0 容器或离线依赖；PG17 CI 使用按官方 REST 契约构造的 mock 侧车，不证明真实容器可运行。详情见 [未发布说明](docs/releases/unreleased-p2-mem0-sidecar.md)。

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

需要 S1 沙箱的代码复核时，在专用 Linux 主机上部署完整 Compose 栈。用 `stat -c %g /var/run/docker.sock` 查 Docker 套接字组，将结果填入 `DOCKER_GID`，再运行 `wcompose --profile build build` 和 `wcompose up -d --wait`。`sandboxd` 能访问 Docker 套接字，应按宿主机级权限管理。

升级前备份 PostgreSQL 并试恢复，保留旧镜像和凭据加密主密钥。回退程序不等于回退数据库。详见[运行与验收手册](docs/operations-p1.md)。

## 架构与边界

```text
Web / REST / MCP → core → 工具网关 → 凭据代理 → 目标系统
                              └──→ S1 沙箱（需要隔离执行时）
```

- **core** 提供工作台、审批、任务调度和模型网关，任务与审计记录存入 PostgreSQL。
- **工具网关** 按请求人、Bot 负责人和 Charter 的共同权限检查资源范围，再按风险决定是否放行。模型只提出意图，不直接调用目标系统。
- **可选模型**通过 `WARDEN_MODELS` 接入 OpenAI 兼容端点；留空使用基于角色预案的离线模型。离线结果用于演示和测试，不代表通用模型能力。
- **自动化入口**包括 REST、Webhook 和 MCP。MCP 可按账号权限派发任务和查看结果，不提供审批操作。

当前是**预览版**。已覆盖独立 PostgreSQL、浏览器和模拟集群中的核心流程；本版未部署到云机。真实 Kubernetes、S1 沙箱、TLS 和高可用需要分别验收。完整 Gym、多租户、企业身份接入与 S2/S3 不在本版范围内。

[安全边界](docs/security.md) · [影子期和审批前检查](docs/shadow-critic.md) · [技能版本](docs/skills.md) · [设计与路线图](docs/design/warden-design-v2.md)

## 长期记忆治理

长期记忆通过 `/api/memory/` 的后端治理接口管理：候选须经人工审核才可召回，召回必须指定 scope，过期记忆不返回。审核人可拒绝候选或显式替代同 scope、同 key 的现有记忆。遗忘会擦除正文并保留墓碑，阻止相同内容重新进入待审队列。

**恢复前务必独立保存最新墓碑清单。** 从旧数据库备份恢复后，管理员或安全人员须在开放服务前重放该清单，才能擦除备份中已遗忘的内容；旧备份本身不会自动获得后来产生的墓碑。墓碑包含内容哈希和范围等元数据，需按敏感数据保护。接口与限制见[未发布说明](docs/releases/unreleased-p2-memory-governance.md)。

## 开发验证

用 Go 1.26 运行 `go build ./...` 和 `go test ./...`。设置 `WARDEN_TEST_DATABASE_URL` 后执行数据库用例，地址必须指向支持创建 schema 的可丢弃实例。

浏览器回归使用 Python、Playwright 和 Chromium。安装依赖后运行 `python -m unittest discover -s test/browser -v`；真实账号和网关记录的验收命令见[运行与验收手册](docs/operations-p1.md)。
