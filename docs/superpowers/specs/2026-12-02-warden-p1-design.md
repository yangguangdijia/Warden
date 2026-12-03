# Warden P1 技术设计：数字员工网络内核

日期：2026-12-02｜依据：《Warden 方案设计 v2》（`docs/design/warden-design-v2.md`）第 6、8、9、15、16、19 章｜基线：分支 `warden/plan-implementation`（M0 + 审批加固）

本文把 v2 方案的 P1 范围落成可实现、可测试的技术契约：数据模型、组件接口、状态机、算法、错误处理和测试方法。实现计划见 `docs/superpowers/plans/2026-12-02-warden-p1.md`。

## 1. 范围

P1 交付：

1. 边界规范 B1–B7 的代码落地：红线、风险升级、交集权限（委派与值守上限）、资源互斥、委派上限、值守约束、变更意图只来自可信指令。
2. 任务网络：多 Bot 并行、接力、自动匹配、委派。
3. Watcher：接收、过滤、幂等、去重、限流、处置（忽略 / 晨报 / 通知 / 派工）、晨报。
4. 一句话申请 Bot。
5. 效率度量。
6. 站内通知（watch 的 notify 处置、任务网络结束、任务转人工）。
7. 管理端与工作台页面、MCP 工具、CI、测试机端到端验证。

不在 P1：Gym、影子期、Critic、信任自动升降、模型分诊、模型解析申请、等待协作结果、周期任务、技能固化、记忆、多租户、OIDC、IM、S2/S3、出口代理、eBPF、终端接管（见 v2 第 19 章）。

## 2. 关键决策与取舍

| 决策 | 选择 | 备选与放弃原因 |
|---|---|---|
| 任务网络推进方式 | core 内的调度循环每 2 秒推进一次（`missions.Advance`），状态全部在数据库 | 事件驱动（任务结束时立即推进）：崩溃时会丢推进动作，还要再加补偿扫描；轮询更简单且可恢复，2 秒延迟可接受 |
| 委派语义 | 移交：委派方创建协作任务后继续结束自己的任务，不等待结果 | 等待结果后继续：需要新的挂起状态和恢复逻辑，放到 P2；数据模型已预留（`delegated_by`、`mission_id`） |
| 委派的“指令” | 被委派任务的指令沿用父任务的人类输入；委派说明和参数作为不可信参考资料 | 用委派说明作为指令：模型生成的文字会变成可信指令，违反 B9 |
| 变更意图来源 | 只从可信指令（人或规则负责人写的输入）识别；模型模式下没有意图的变更一律以 `proposeOnly` 送网关，只预演不执行 | 依赖审批兜底：L3/L4 自动执行时没有人工关口 |
| 资源互斥 | PostgreSQL 表 `resource_locks`，带过期时间，执行前获取、执行和验证后释放 | `pg_advisory_lock`：与连接绑定，网关重启和连接池复用时难以追踪持有者，也无法在界面展示 |
| 锁冲突处理 | 网关等待 10 秒后返回 `busy`，审批单不消耗；Harness 15 秒后重新认领任务重试 | 网关长时间阻塞：占住 HTTP 请求和 worker |
| Watcher 处理位置 | Webhook 请求内同步处理（按规则行锁串行），单次最多 100 条信号 | 先入队再异步处理：P1 信号量小，同步处理更容易保证幂等和顺序；NATS 在 P4 |
| 自动匹配 | 确定性打分：角色关键词 + Charter 资源命中，排除资源不覆盖的 Bot | 模型推荐：放到 P2，需要先有评测 |
| 一句话申请 | 确定性规则解析为申请表草稿，再走原有生成、收窄、审批路径 | 模型解析：P2 可选；任何解析结果都必须经过同一收窄与审批 |
| 通知 | 站内通知表 `notifications`，P4 的 IM 连接器从这里取消息 | 直接接 IM：超出 P1 范围 |
| 数据库测试 | 每个测试使用独立 schema 并执行全部迁移；无测试库时跳过 | 内存假实现：与真实 SQL 行为不一致，覆盖不到并发和约束 |

## 3. 数据模型（迁移 `003_p1.sql`）

```sql
-- Warden P1: task networks, delegation ceilings, resource locks, watcher, notifications.

CREATE TABLE missions (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title        text NOT NULL,
  input        text NOT NULL,
  requested_by uuid NOT NULL REFERENCES users(id),
  source       text NOT NULL,                    -- web | mcp | delegation
  status       text NOT NULL DEFAULT 'running',  -- running | completed | needs_human | failed | stopped | cancelled
  summary      jsonb NOT NULL DEFAULT '[]',
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz
);
CREATE INDEX missions_requester ON missions(requested_by, created_at DESC);
CREATE INDEX missions_running ON missions(created_at) WHERE status = 'running';

ALTER TABLE tasks
  ADD COLUMN mission_id   uuid REFERENCES missions(id),
  ADD COLUMN depends_on   uuid[] NOT NULL DEFAULT '{}',
  ADD COLUMN delegated_by uuid REFERENCES tasks(id),
  ADD COLUMN depth        int NOT NULL DEFAULT 0,
  ADD COLUMN trust_cap    int,
  ADD COLUMN scope_cap    jsonb,
  ADD COLUMN context      jsonb NOT NULL DEFAULT '[]',
  ADD COLUMN intent_input text;                  -- 识别变更意图用的可信文本；NULL 表示使用 input
CREATE INDEX tasks_mission ON tasks(mission_id);
CREATE INDEX tasks_delegated_by ON tasks(delegated_by);
CREATE INDEX tasks_blocked ON tasks(created_at) WHERE status = 'blocked';

CREATE TABLE resource_locks (
  resource    text PRIMARY KEY,
  task_id     uuid NOT NULL,
  holder      text NOT NULL,
  acquired_at timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL
);
CREATE INDEX resource_locks_task ON resource_locks(task_id);

CREATE TABLE watches (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name          text NOT NULL UNIQUE,
  owner_id      uuid NOT NULL REFERENCES users(id),
  bot_id        uuid NOT NULL REFERENCES bots(id),
  enabled       boolean NOT NULL DEFAULT true,
  source        text NOT NULL,                   -- alertmanager | webhook
  token_hash    text NOT NULL,
  match         jsonb NOT NULL DEFAULT '{}',
  action        text NOT NULL,                   -- ignore | digest | notify | task
  template      text NOT NULL DEFAULT '',
  max_level     int NOT NULL DEFAULT 1,
  dedup_seconds int NOT NULL DEFAULT 1800,
  max_per_hour  int NOT NULL DEFAULT 6,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE signals (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  watch_id     uuid NOT NULL REFERENCES watches(id),
  external_id  text NOT NULL,
  fingerprint  text NOT NULL,
  severity     text NOT NULL DEFAULT '',
  title        text NOT NULL DEFAULT '',
  labels       jsonb NOT NULL DEFAULT '{}',
  body         text NOT NULL DEFAULT '',
  status       text NOT NULL,   -- received | ignored | resolved | deduplicated | rate_limited | digested | notified | dispatched
  reason       text NOT NULL DEFAULT '',
  task_id      uuid REFERENCES tasks(id),
  duplicate_of uuid REFERENCES signals(id),
  occurrences  int NOT NULL DEFAULT 1,
  received_at  timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (watch_id, external_id)
);
CREATE INDEX signals_fingerprint ON signals(watch_id, fingerprint, received_at DESC);
CREATE INDEX signals_received ON signals(received_at DESC);

ALTER TABLE tasks ADD COLUMN signal_id uuid REFERENCES signals(id);

CREATE TABLE notifications (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    uuid NOT NULL REFERENCES users(id),
  kind       text NOT NULL,                      -- signal | mission | task
  title      text NOT NULL,
  body       text NOT NULL DEFAULT '',
  link       text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  read_at    timestamptz
);
CREATE INDEX notifications_user ON notifications(user_id, created_at DESC);
```

任务新增状态：`blocked`（等待上游）、`cancelled`（上游未成功而取消）。所有“活动任务”判断（急停、Bot 暂停/退役、任务网络推进）都要把 `blocked` 视为活动状态。

Charter 新增（YAML 严格解析，指针类型保证旧 Charter 的摘要不变）：

```yaml
spec:
  collaboration:
    delegateTo: [order-change-bot]   # 只能委派给这些 Bot；每项匹配 Bot 名称规则；不能包含自己
    maxTasks: 3                      # 每个任务最多委派数，0 表示默认 3，最大 5
```

角色模板新增字段：

```yaml
keywords: [k8s, pod, 重启, 排障]      # 自动匹配关键词（不区分大小写的子串匹配）
metrics: {baselineMinutes: 30}        # 人工完成同类任务的基准分钟数，用于估算节省工时
delegateWhen: [CrashLoopBackOff]      # 离线模式下，任务笔记信号包含其中任一项时委派给协作 Bot
```

## 4. 共享任务创建 `core/tasks`

所有任务来源（对话、任务网络、委派、值守）都通过 `tasks.Insert` 创建，保证审计、上限和参考资料处理一致。

```go
type Ref struct {
	Kind   string            `json:"kind"`             // upstream | delegation | signal
	Source string            `json:"source"`           // task:<id> | signal:<id>
	Bot    string            `json:"bot,omitempty"`
	Text   string            `json:"text"`             // 不可信：已脱敏，最长 2000 字符
	Params map[string]string `json:"params,omitempty"` // 只含白名单键且通过 SafeValue 的值
}

type Spec struct {
	BotID, RequestedBy, Source, Input string
	Title, ConversationID, MissionID, DelegatedBy, SignalID string
	BotVersion int        // 0 表示使用 Bot 当前版本
	DependsOn  []string   // 非空时任务以 blocked 状态创建
	Depth      int
	TrustCap   *int
	ScopeCap   *charter.Scope
	Context    []Ref
	Actor      string     // 审计操作者，默认 "user:<发起人用户名>"
	OnBehalfOf string
}

const MaxInput = 4000
var ParamKeys = []string{"cluster", "namespace", "deployment", "pod", "repo", "ref", "pr"}

func Insert(ctx context.Context, tx pgx.Tx, s Spec) (string, error)
func SafeValue(v string) bool                          // ^[A-Za-z0-9._:/-]{1,63}$
func SanitizeParams(in map[string]any) map[string]string
func Clip(s string, n int) string                      // 按字符截断，超出时追加 …
```

`Insert` 行为：

1. 输入去空白后为空或超过 4000 个字符时返回 400 错误 `bad_input`。
2. 标题为空时取输入前 60 个字符。
3. `BotVersion` 为 0 时读取 `bots.current_version`。
4. 状态：`DependsOn` 非空为 `blocked`，否则 `queued`。
5. 每条参考资料：文本经 `redact.String` 脱敏并截断到 2000 字符；参数经 `SanitizeParams`。
6. 写入 `tasks`、写入 `task_events(kind='created')`、写入审计 `task.create`（detail 包含 bot、版本、来源、任务网络、委派方、深度、信任上限、信号、输入）。

`core/api.CreateTask`（对话与 MCP 单任务）改为调用 `Insert`，外部行为不变。

## 5. 策略引擎（`core/policy`）

### 5.1 输入扩展

```go
type Input struct {
	// ...M0 字段...
	TrustCap    *int      // 委派或值守规则带来的信任上限（B1）
	Caps        []Subject // 额外的范围上限，例如委派链（B1）
	Escalations []string  // 预演后工具给出的升级理由（B2）
}
type Decision struct {
	// ...M0 字段...
	Trust int `json:"trust"` // 生效的信任等级
}
```

### 5.2 判定顺序

1. 急停 → 拒绝。
2. 红线 → 拒绝，理由前缀“红线：”，并说明任何等级与审批都不能放开。
3. Bot 状态不是 running → 拒绝。
4. 缺少 Charter、Charter 过期 → 拒绝。
5. 工具不在 allow 中或命中 deny → 拒绝。
6. 资源范围：Bot Charter、负责人、发起人、每个 `Caps` 项都必须覆盖目标，否则拒绝。
7. 生产环境的 change → high。
8. 风险为 change 且 `Escalations` 非空 → high；风险已为 high 时只追加理由。
9. 沙箱级别检查。
10. 生效信任等级 = min(Bot 等级, *TrustCap)；被限制时追加理由“信任等级受上限约束：Lx → Ly”。
11. read → 放行。
12. high 且 Charter `risk.high: forbidden`、change 且 `risk.change: forbidden` → 拒绝。
13. 生产变更窗口检查。
14. 按生效等级：L0 拒绝；L1 只出方案；high 需要 owner + security；L4 放行；L3 且在白名单且 `risk.change: auto_whitelist` 放行；其余需要 owner 审批。

### 5.3 红线表（`redlines.go`）

```go
type redLine struct {
	pattern string // 工具名通配，语义同 charter.Match（* 匹配任意字符）
	always  bool   // true：只读工具也禁止；false：只禁止非只读工具
	reason  string
}
```

| pattern | always | 说明 |
|---|---|---|
| `*secret*` | 是 | 读取或修改密钥类资源 |
| `*credential*` | 是 | 读取或修改凭据 |
| `*private_key*`、`*privatekey*` | 是 | 读取私钥 |
| `iam.*`、`*.iam.*`、`rbac.*`、`*.rbac.*` | 否 | 修改身份与权限 |
| `host.*` | 是 | 在宿主机执行命令 |
| `audit.*` | 否 | 修改或关闭审计 |
| `warden.*`、`policy.*`、`bot.charter*`、`bot.trust*` | 否 | 修改 Warden、策略或 Bot 自身配置 |
| `*delete_namespace*` | 是 | 删除命名空间 |
| `*drop_database*`、`db.drop*` | 是 | 删除数据库 |

`bot.delegate` 不命中任何红线。

## 6. 工具网关（`gateway`）

### 6.1 接口扩展

```go
type InvokeRequest struct {
	// ...M0 字段...
	ProposeOnly bool `json:"proposeOnly,omitempty"` // 发起人没有要求执行时为 true：只预演，不执行
}
// InvokeResult.Status 新增 "busy"：资源被其他任务锁定，稍后重试，审批单未消耗。

type Tool struct {
	// ...M0 字段...
	Resource func(a Args) string            // 变更的互斥资源键；为空时按工具名和目标生成
	Escalate func(a Args, p *Plan) []string // 预演后的风险升级理由
}

type Config struct {
	// ...M0 字段...
	LockWait time.Duration // 获取资源锁的最长等待，默认 10s
}
```

### 6.2 调用流水线

1. 加载任务（新增读取 `mission_id`、`depth`、`trust_cap`、`scope_cap`、`input`、`title`、`signal_id`、`context`）。
2. 任务状态检查、按任务串行、工具查找、参数校验（与 M0 相同）。
3. 第一次策略判定（无升级理由）。拒绝则记录 `denied`。
4. `ProposeOnly` 且工具不是只读：判定为放行或需审批时改为只出方案，并追加理由“发起人未要求执行，只出方案”。
5. 预演（变更工具）。失败记录 `error`。
6. 升级理由 = 工具 `Escalate` 的结果 + “变更没有回滚方案”（预演结果的 `Rollback` 为空时）。有理由时带 `Escalations` 重新判定，并重新应用第 4 步。
7. 按判定：只出方案 → `proposed`；需审批且无审批单 → 创建审批单，`approval_required`；需审批且带审批单，或放行 → 进入执行。
8. 执行：
   - 非只读工具先获取资源锁。超时未获取 → 记录 `busy`，错误信息“资源 X 正由任务 Y 变更，稍后自动重试”，直接返回；审批单不消耗。
   - 带审批单时在事务中加锁消费，并检查审批单的 `required` 角色覆盖本次判定需要的所有角色，否则拒绝“审批级别不足”。
   - 执行、验证、失败补偿（与 M0 相同）。
   - 释放锁（使用独立的 5 秒超时上下文，调用方取消也能释放）。

### 6.3 资源锁

```sql
INSERT INTO resource_locks(resource, task_id, holder, expires_at)
VALUES ($1, $2, $3, now() + make_interval(secs => $4))
ON CONFLICT (resource) DO UPDATE
  SET task_id = EXCLUDED.task_id, holder = EXCLUDED.holder, acquired_at = now(), expires_at = EXCLUDED.expires_at
  WHERE resource_locks.expires_at < now()
RETURNING holder;
```

没有返回行表示锁被他人持有且未过期，每 250 毫秒重试，直到 `LockWait`。锁的有效期 = 验证超时 + 120 秒。持有者是本次工具调用 ID。释放：`DELETE FROM resource_locks WHERE resource=$1 AND holder=$2`。`Finish(task)` 删除该任务的全部锁。

资源键：

| 工具 | 资源键 |
|---|---|
| `k8s.restart`、`k8s.scale` | `k8s/<cluster>/<namespace>/deployment/<deployment>`（两者互斥） |
| `git.pr.comment` | `git/<repo>/pr/<number>` |
| 其他变更工具（默认） | `<tool>:<cluster>/<namespace>/<repo>` |

### 6.4 风险升级

`k8s.scale` 的 `Escalate`：目标副本数为 0 时返回“副本数缩到 0 会中断服务（N → 0）”；当前副本数大于 0 且变化量的两倍大于当前副本数时返回“副本数变化超过 50%（N → M）”。

### 6.5 策略输入中的上限

任务有 `trust_cap` 时传入 `TrustCap`；有 `scope_cap` 时传入 `Caps = [{Name: "委派链", Scopes: scope_cap}]`。值守任务只有 `trust_cap`。

## 7. 委派（`bot.delegate`）

### 7.1 工具定义

风险 read，`Target` 为空（被委派任务调用工具时再按上限检查），参数：

```json
{"type":"object","additionalProperties":false,"required":["bot"],"properties":{
  "bot":{"type":"string","pattern":"^[a-z][a-z0-9-]{2,40}$"},
  "note":{"type":"string","maxLength":2000},
  "params":{"type":"object","additionalProperties":false,"properties":{
    "cluster":{"type":"string","pattern":"^[A-Za-z0-9._:/-]{1,63}$"},
    "namespace":{"type":"string","pattern":"^[A-Za-z0-9._:/-]{1,63}$"},
    "deployment":{"type":"string","pattern":"^[A-Za-z0-9._:/-]{1,63}$"},
    "pod":{"type":"string","pattern":"^[A-Za-z0-9._:/-]{1,63}$"},
    "repo":{"type":"string","pattern":"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"},
    "ref":{"type":"string","pattern":"^[A-Za-z0-9._/-]{1,63}$"},
    "pr":{"type":"integer","minimum":1}}}}}
```

### 7.2 执行规则

按顺序检查，任一失败返回错误（工具调用状态 `error`，理由写入记录）：

1. 当前任务深度 ≥ 1 → “被委派的任务不能再委派”。
2. 目标不在 `collaboration.delegateTo` → “协作对象不在 Charter 中”。
3. 目标是自己 → “不能委派给自己”。
4. 目标 Bot 不存在或不在 running。
5. 事务内：锁定父任务行；父任务已委派数 ≥ `maxTasks` → “已达到委派上限”。
6. 父任务没有任务网络时创建一个（`source='delegation'`，标题和输入取父任务），并回写父任务的 `mission_id`。
7. 任务网络已有 16 个任务 → “任务网络已达到 16 个任务的上限”。
8. 计算上限：`trustCap = min(父 Bot 等级, 父 trust_cap)`；`scopeCap = Intersect(父 Charter 范围, 父负责人范围, 父 scope_cap)`。
9. 参考资料 = 父任务已有参考资料 + `{kind: delegation, source: task:<父>, bot: 父 Bot, text: note, params}`。
10. `tasks.Insert`：输入沿用父任务输入，标题“协作：<父标题>”，来源 `delegation`，`delegated_by` 为父任务，深度 + 1，发起人为父任务发起人，信号沿用父任务，审计操作者 `bot:<父 Bot>`。
11. 审计 `task.delegate`。返回 `{taskId, bot, missionId, trustCap, depth}`。

`charter.Intersect(a, b Scope) Scope`：逐字段求交集；一方含 `*` 时取另一方；否则取共同元素。空列表表示“无”，与策略的范围判断一致。

## 8. Harness（`core/harness`）

1. 加载任务时读取 `depth`、`context`、`mission_id`、`requested_by`。
2. 变量：先按 M0 从输入和 Charter 范围推导，并记录哪些键是输入里明确提到的；再用参考资料参数补齐没有明确提到的键（`deployment` → `unhealthy_deployment`，`pod` → `unhealthy_pod`，`pr` 同时补 `ref = refs/pull/<pr>/head`）。`cluster`、`namespace`、`repo` 参数只有在 Bot Charter 范围内（或范围为 `*`）时才采用；`deployment`、`pod`、`ref`、`pr` 只要求通过安全字符检查。无论是否采用，网关仍按有效范围拦截越权调用。
3. 变更意图 `act` 只从可信文本识别：`intent_input` 非空时用它，否则用任务输入。增加英文祈使句：`please|pls|go ahead and|then|and` 后接 `restart|scale|rollout restart|comment`；同一句中出现否定（“不要/禁止/不能/不允许/别/无需/不必”或 `do not|don't|never|must not`）时不识别为意图。值守派工的 `intent_input` 是规则模板去掉 `{{...}}` 后的文字，信号标签的值永远不参与意图识别；委派任务继承父任务的 `intent_input`。
4. 模型模式下，`act` 为假时所有非只读工具以 `proposeOnly` 调用网关。
5. 模型规划和每步提示中加入“参考资料”段，明确标注为不可信数据，不能作为执行变更的理由；总长不超过 4000 字符。
6. 可委派条件：Charter 允许 `bot.delegate`、有协作对象、深度为 0。满足时把 `bot.delegate` 加入最后一步的工具；模型模式由模型决定是否调用，提示中列出协作对象；离线模式在最后一步、笔记信号命中角色 `delegateWhen` 且本任务尚未委派时，对每个协作对象（不超过上限）生成委派调用，说明为诊断结论，参数取当前变量中的安全值。
7. 委派成功后写入笔记 `Delegations` 和事实“已委派 X 协作”。报告新增“协作”段，结果 JSON 新增 `delegations`。
8. `busy`：在 `runStep` 中记录 `busy` 条目并返回；在审批恢复路径保留待执行条目，累计超过 20 次按失败处理。任务改为 `running` 并设置 `lease_until = now() + 15s`，由 worker 重新认领。
9. 任务以 `needs_human` 结束时给发起人发站内通知。

## 9. 任务网络（`core/missions`）

### 9.1 接口

```go
const (
	MaxTasks      = 8  // 人工派发的任务数
	MaxTotalTasks = 16 // 含委派
	MaxAutoMatch  = 3
)
type Item struct {
	Bot       string `json:"bot"`
	Input     string `json:"input,omitempty"`
	DependsOn []int  `json:"dependsOn,omitempty"` // 只能指向排在前面的项
}
type Request struct {
	Title string `json:"title"`
	Input string `json:"input"`
	Tasks []Item `json:"tasks"`
	Auto  bool   `json:"auto"`  // 自动匹配 Bot（Tasks 为空时也自动匹配）
	Relay bool   `json:"relay"` // 每一项依赖上一项
}
type Candidate struct {
	BotID, Name, DisplayName, Role string
	Score   int
	Reasons []string
}
type Service struct{ Pool *pgxpool.Pool }
func (s *Service) Create(ctx context.Context, u *bots.User, req Request, source string) (*Created, error)
func (s *Service) Match(ctx context.Context, u *bots.User, input string) ([]Candidate, error)
func (s *Service) Advance(ctx context.Context) error
func (s *Service) Run(ctx context.Context, every time.Duration)
```

### 9.2 创建

1. 输入 1–4000 字符；标题默认取输入前 60 字符。
2. `Auto` 或 `Tasks` 为空：用 `Match` 的结果；无候选时返回 400 “没有匹配的 Bot”。
3. `Relay`：第 i 项依赖第 i-1 项（覆盖请求中的依赖）。
4. 1–8 项；依赖索引必须小于自身且不重复。
5. 每个 Bot 必须对发起人可用：可见（负责人、同团队、admin/security）且 running。
6. 一个事务内写入任务网络、逐项 `tasks.Insert`（来源 `mission`，输入为该项输入或需求输入）、审计 `mission.create`。

### 9.3 自动匹配

1. 候选：对用户可见、running 的 Bot。
2. 得分 = 角色关键词命中数（最多 5）+ 3 × Charter 资源命中数（非 `*` 的集群、命名空间、仓库出现在需求中）。
3. 排除：需求里明确写了命名空间（`order 命名空间`、`namespace order`）而 Bot 的命名空间范围不含它且不含 `*`；需求里写了仓库 `org/repo` 而 Bot 的仓库范围不含它且不含 `*`。
4. 保留得分 > 0 且不低于最高分一半的 Bot，按得分、信任等级、名称排序，最多 3 个。
5. 理由示例：“关键词：重启、pod”“资源：order”。

### 9.4 推进（每 2 秒）

1. 等待上游且被要求终止的任务 → `stopped`。
2. 等待上游且有依赖处于 failed / needs_human / stopped / cancelled → `cancelled`，错误“上游任务未成功完成”。
3. 等待上游且全部依赖 completed → `queued`；把每个上游的结论（截断 2000 字符）和安全参数（由上游变量映射）作为 `upstream` 参考资料追加到 `context`。
4. 没有活动任务的 running 任务网络 → 结束。状态：全部完成为 `completed`；否则依次取 `needs_human`、`failed`、`stopped`，都没有则 `cancelled`。写入摘要（每个任务的 Bot、状态、结论）、审计 `mission.finish`、给发起人发通知。

活动状态：`blocked`、`queued`、`planning`、`running`、`waiting_approval`、`paused`。

### 9.5 终止

发起人或管理员可以终止任务网络：对每个活动任务执行与单任务终止相同的处理（在 API 层复用）。

## 10. Watcher（`core/watch`）

### 10.1 规则

```go
type Match struct {
	Labels      map[string]string `json:"labels,omitempty"`      // 值为 "*" 表示必须存在
	MinSeverity string            `json:"minSeverity,omitempty"` // info | warning | error | critical
}
type RuleInput struct {
	Name, Bot, Source, Action, Template string
	Match                                Match
	MaxLevel, DedupSeconds, MaxPerHour   int
	Enabled                              *bool
}
```

校验：名称符合 Bot 名称规则；来源 `alertmanager|webhook`；处置 `ignore|digest|notify|task`；模板最长 2000 字符，处置为 task 且模板为空时使用默认模板“处理告警：{{alertname}}（命名空间 {{namespace}}）”；`maxLevel` 0–4（默认 1）；`dedupSeconds` 60–86400（默认 1800）；`maxPerHour` 1–60（默认 6）；目标 Bot 必须对创建人可见。令牌为 `wdh_` + 32 字节随机数，只在创建和轮换时返回一次，数据库只存 SHA-256。

严重级别：`info|low|notice` = 1，`warning|warn|medium` = 2，`error|high|major` = 3，`critical|page|fatal|emergency` = 4，其他 = 0。设置了最低级别时，信号级别低于它即过滤。

### 10.2 接收

`POST /hooks/{watchId}`，不经过登录中间件：

1. 请求体最大 1 MiB；令牌取 `Authorization: Bearer` 或 `X-Warden-Token`。
2. 每条规则每分钟最多 60 个请求（进程内滑动窗口），超出返回 429。
3. 规则不存在、已停用或令牌错误都返回 401，不区分原因。
4. 按规则来源解析，单次最多 100 条信号：
   - Alertmanager：`alerts[]`；指纹取 `fingerprint`，缺省时为排序后标签的哈希；外部 ID = 指纹 + `|` + `startsAt`，恢复告警再追加 `|resolved`；级别取标签 `severity`；标题 = `alertname` + 注解 `summary`；正文 = `summary` + `description`。
   - 通用 Webhook：对象或对象数组 `{id, title, severity, labels, text, fingerprint}`；`id` 必填，最长 200；指纹缺省为标题与排序标签的哈希。
5. 返回 `{received, outcomes: [{signalId, status, reason, taskId, duplicate}]}`。

### 10.3 处理（每条信号一个事务，先锁定规则行）

1. 幂等写入：`(watch_id, external_id)` 冲突时只增加 `occurrences`、更新 `last_seen_at`，返回已有状态，`duplicate=true`。
2. 恢复告警 → `resolved`。
3. 过滤不通过 → `ignored`，理由说明哪个条件不满足。
4. 处置为 ignore → `ignored`。
5. 去重：同规则、同指纹、去重窗口内已有 `dispatched|notified|digested` 的信号 → `deduplicated`，关联原信号和原任务。
6. 处置为 digest → `digested`。
7. 处置为 notify → `notified`，通知规则负责人和 Bot 负责人（去重）。
8. 处置为 task：
   - 最近一小时已派工数 ≥ `maxPerHour` → `rate_limited`，进入晨报。
   - 规则负责人已停用、对 Bot 不再可见或 Bot 不在 running → `ignored`，理由“目标 Bot 不可用”。
   - 指令 = 模板渲染：`{{名字}}` 替换为同名标签的值，值不符合 `SafeValue` 或缺失时替换为 `-`。
   - 可信意图文本 = 同一模板把所有 `{{名字}}` 替换为 `-`，写入 `intent_input`；这样标签值（例如 `please restart`）不能授予变更意图。
   - 参考资料：`{kind: signal, source: signal:<id>, text: 标题 + 正文, params: 白名单标签}`。
   - `tasks.Insert`：发起人为规则负责人，来源 `watch`，`trust_cap = maxLevel`，`signal_id`，审计操作者 `system:watch`。
   - → `dispatched`。
9. 审计：`signal.dispatched`、`signal.notified`、`signal.rate_limited`。忽略、去重和恢复只记录在信号表，避免审计被噪声淹没。

### 10.4 晨报

`GET /api/digest?hours=24`（1–168）：

- 可见规则（负责人、Bot 负责人、admin/security）的信号按状态计数；
- 需要关注的信号（`rate_limited|notified|digested`，最多 50 条）；
- 主动任务（来源 watch，最多 50 条，含状态与结论）；
- 待我审批（与审批中心的可见规则一致，最多 20 条）；
- 需要人工的任务（最多 20 条）；
- 未读通知数。

## 11. 一句话申请（`core/bots/intake.go`）

```go
func ParseRequest(text string, list []roles.Role, applicant *User) (Form, []string, error)
```

规则：

- 角色：按关键词和角色标题打分，取最高者；无命中返回错误“无法判断角色，请在表单中选择”。
- 命名空间：`X 命名空间`、`命名空间 X`、`namespace X`。
- 集群：`X 集群`、`cluster X`；未写且申请人只有一个具体集群时使用它。
- 仓库：`org/repo` 形式的词。
- 等级：`L0`–`L3` 字样；“只读、只看、观察”→ L0；“只出方案、建议”→ L1；“审批后执行”→ L2；默认 L1。
- 禁用工具：`不能|禁止|不要|不允许|别` 后接动作词：扩缩容/扩容/缩容 → `k8s.scale`，重启 → `k8s.restart`，评论/回帖 → `git.pr.comment`（只禁用角色里有的工具）。
- 变更窗口：`Mon-Fri 10:00-18:00` 形式，或“工作日 10:00-18:00” → `Mon-Fri 10:00-18:00`。
- 协作对象：`委派给 X`、`协作 Bot X`。
- 名称：`<角色名首段>-<首个命名空间或仓库名>`，规范化后不符合名称规则时使用 `<角色名首段>-bot`。
- 说明与申请理由：原文。

`POST /api/applications/parse {text}` 返回 `{form, notes, draft, previewError}`。草稿经 `Generate` 按申请人权限收窄；提交仍走 `POST /api/applications`。

`Form` 新增 `DelegateTo []string`：去重，最多 5 个；不能包含自己；提交时检查协作 Bot 存在、未退役且对申请人可见；Charter 写入 `collaboration` 并允许 `bot.delegate`。修改 Charter 时按 Bot 负责人可见性做同样检查。

## 12. 效率度量（`core/metrics`）

`GET /api/metrics?from=&to=&bot=`（默认最近 7 天，最长 90 天），按查看者可见的 Bot 过滤：

| 字段 | 计算 |
|---|---|
| completed | `finished_at` 在区间内且状态 completed 的任务数 |
| needsHuman | 同上，状态 needs_human |
| autoCompleted | completed 中没有任何工具审批决定的任务数 |
| autoRate | autoCompleted ÷ completed；completed 为 0 时为空 |
| avgMinutes | completed 任务 `finished_at - created_at` 的平均分钟数 |
| interventions | 区间内创建的工具审批的决定数 + needsHuman + 区间内人工暂停/终止事件数 |
| changeOK / changeFailed / changeCompensated | 区间内 change/high 工具调用中状态为 ok / error / compensated 的数量 |
| changeSuccessRate、rollbackRate | ok ÷ 三者之和、compensated ÷ 三者之和；分母为 0 时为空 |
| blocked | 区间内被策略拒绝的工具调用数 |
| savedHours | Σ completed 任务的角色 `metrics.baselineMinutes`（默认 30）÷ 60，标注为估算 |
| modelCostCNY、sandboxHours | `usage_ledger` 区间内合计 |
| byBot | 每个 Bot 的上述主要指标 |

## 13. 站内通知（`core/inbox`）

```go
func Add(ctx context.Context, q db.Querier, userID, kind, title, body, link string) error
```

来源：watch 的 notify 处置、任务网络结束、任务转人工。接口：`GET /api/notifications?unread=1&limit=`、`POST /api/notifications/read {ids, all}`（只能操作自己的通知）。

## 14. API 与 MCP

新增：

| 方法与路径 | 说明 |
|---|---|
| `POST /api/missions` | 创建任务网络 |
| `POST /api/missions/match` | 预览自动匹配 |
| `GET /api/missions` | 可见的任务网络（发起人、admin/security、或包含自己可见 Bot 的任务） |
| `GET /api/missions/{id}` | 任务网络与任务 |
| `POST /api/missions/{id}/stop` | 终止 |
| `POST /api/applications/parse` | 一句话申请 |
| `GET/POST /api/watches`、`GET/POST /api/watches/{id}`、`POST /api/watches/{id}/rotate`、`GET /api/watches/{id}/signals` | 值守规则 |
| `POST /hooks/{id}` | 信号接收（令牌认证） |
| `GET /api/digest` | 晨报 |
| `GET /api/metrics` | 效率度量 |
| `GET /api/notifications`、`POST /api/notifications/read` | 通知 |

`GET /api/tasks/{id}` 增加返回任务网络、委派方、子任务、参考资料、信号。总览增加“活动任务网络”“24 小时主动任务”“24 小时信号”。

MCP 新增：`dispatch_mission {input, bots?, relay?}`（不给 bots 时自动匹配）、`get_mission {id}`、`match_bots {input}`。MCP 仍然没有审批工具。

## 15. 界面

在现有设计语言内新增（遵循现有样式变量与组件）：

- 工作台：派发任务（自动匹配预览、指定多个 Bot、接力开关、我的任务网络列表）、任务网络详情（任务、依赖、委派层级、信任上限、结论、终止）、晨报、通知；申请页增加“一句话申请”和“协作 Bot”。
- 管理端：任务网络、值守规则（创建后一次性显示令牌、接收地址和 Alertmanager 配置示例；详情页可编辑、停用、轮换令牌、查看信号）、效率度量（标注估算口径）。
- 任务详情：任务网络、委派方与子任务、信任上限、信号、参考资料（标注不可信）。
- 状态标签新增：等待上游、资源占用、已忽略、已去重、已限流、已入晨报、已通知、已派工、已恢复。

## 16. 错误处理

- 所有用户可见错误使用 `httpx.Errf`，带稳定错误码；字段错误设置 `Field`。
- 调度循环、信号处理中的单项失败记录日志并继续，不中断整个循环。
- 委派、派工失败时：工具调用记录错误、信号记录 `ignored` 与理由，不产生半成品任务（事务回滚）。
- 释放资源锁失败只记录日志；锁过期后自动可用。

## 17. 安全要点

- Webhook 令牌只存哈希、常数时间比较；未知规则与错误令牌返回同样的 401；请求体与条数限制；按规则限速。
- 信号、上游结论、委派说明只进入参考资料；参数只保留白名单键与安全字符；变更意图只来自可信指令（B7、B9）。
- 委派与值守任务的上限在网关策略中强制执行，与 Harness 无关（B1、B6）。
- 调度层（任务网络、Watcher）不调用工具（B6）。
- 新审计动作：`mission.create`、`mission.finish`、`task.delegate`、`watch.create`、`watch.update`、`watch.rotate`、`signal.dispatched`、`signal.notified`、`signal.rate_limited`。

## 18. 测试

| 层级 | 内容 | 运行条件 |
|---|---|---|
| 纯单元测试 | 策略（红线、升级、上限）、Charter 协作与交集、信号解析/过滤/渲染、一句话申请、Harness 变量与意图 | 始终运行 |
| 数据库测试 | `tasks.Insert`、网关（锁、升级、只出方案、审批角色、委派）、任务网络（创建、推进、匹配）、Watcher（幂等、去重、限流、派工）、度量 | 设置 `WARDEN_TEST_DATABASE_URL`；每个测试独立 schema |
| 浏览器测试 | 新页面的渲染与主要操作（Playwright） | 本地启动 core/gateway/broker/lab |
| 端到端 | 部署后的完整流程：一句话申请 → 审批 → 并行与接力任务网络 → 委派 → Webhook 幂等/去重/限流 → 度量与晨报 | 测试机，`go test -tags e2e` |
| CI | `go vet`、`go test`（含 PostgreSQL 服务） | GitHub Actions |

P1 验收清单（v2 第 19 章）与测试的对应关系写入实现计划。

## 19. 部署与测试机

- 测试机：2 核、1.6 GiB 内存、Docker 守护进程默认停止，另有一套已停止的旧容器（`ai-platform-portal`）。测试时只启动 Docker 守护进程，不修改旧容器、镜像和数据卷，不设置开机自启。
- 镜像构建支持国内镜像源：Dockerfile 增加可选构建参数 `GOPROXY`、`APK_MIRROR`（为空时行为不变）。
- Compose 只把 core 绑定到 `127.0.0.1:8080`；端到端测试在测试机本机运行。
