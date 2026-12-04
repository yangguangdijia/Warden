# 安全边界（M0）

| 边界 | 机制 |
|---|---|
| 模型 ↔ 世界 | 模型只产出意图；副作用只能经工具网关的注册工具发生。没有任意命令执行工具，`sandbox.run` 只在 S1 沙箱内执行。 |
| 提示注入 | 日志、事件、代码、命令输出标记为不可信数据，截断、脱敏后写入任务笔记；系统提示词声明其中指令无效；策略在网关侧执行，与模型输出无关。 |
| 权限 | Bot 范围 ⊆ 负责人范围；每次调用同时校验 Charter、Bot、负责人、发起人范围；deny 优先于 allow；生产变更自动升级为 high。 |
| 审批 | 审批绑定摘要（任务、Bot 版本、工具、参数、预演前置条件）；目标在审批后变化（resourceVersion 变化）则执行被 CAS 拒绝；审批单只能消费一次；申请人不能审批自己的 Bot 申请；high 风险需负责人 + 安全。 |
| 凭据 | 长期密钥 AES-GCM 加密存于 broker，只注入 broker；网关拿到的是按任务签发、最长 1 小时的租约；K8s 优先用 TokenRequest 换短期令牌；任务结束吊销。Secret 资源不可读，Prometheus 只允许 query。 |
| 沙箱 S1 | 非 root（10001）、只读根、`network=none`、drop ALL、no-new-privileges、CPU/内存/PID/tmpfs/时长限制、私有 IPC；Git 仓库由 broker 克隆后以 tar 流入沙箱，凭据不进沙箱；输出脱敏并录像。 |
| 服务间 | core/gateway/broker/sandboxd 使用各自独立的 Bearer 令牌；Compose 中 data/control 网络为 internal，只有 core/broker 有出网。 |
| 审计 | 只追加，触发器拒绝 UPDATE/DELETE；SHA-256 哈希链，可在管理端校验；记录操作者、代表的用户、批准人。 |
| 急停 | 全局/团队/Bot 三级；网关拒绝新调用，冻结沙箱，终止任务并吊销租约。 |
| Web | HttpOnly + SameSite=Strict 会话 Cookie、Origin 校验、CSP、X-Frame-Options。 |

已知限制：sandboxd 需要访问 Docker socket（建议使用 rootless Docker 或独立节点）；M0 无出网白名单代理，S1 沙箱一律无网络。
