# 合成评测与版本启用门禁

本门禁判断已经生成的合成评测结果是否允许启用某个候选。Warden 不生成用例，不从真实任务导入数据，不执行回放、工具或外部模型。现有 Bot 离线回放 API 仍用于诊断，记录不能自行成为启用证据；版本启用仍须通过既有审批与执行授权。

## 受信输入

`WARDEN_RELEASE_EVIDENCE_FILE` 指向运维方维护的本地普通 JSON 文件，上限 4 MiB。只允许可信离线发布流程写入该文件及所在目录，core 只读；多实例应使用同一可信来源。替换用同一文件系统的原子替换，不写到正在读取的文件。请求无权指定文件路径、上传结果或调整阈值。`artifactSha256` 是出处标识，不是签名；本门禁不下载或验证外部报告，运维方必须先核实来源和材料并控制文件写权限。不要在输入中包含真实数据、密钥或凭据。

信封字段为 `schema: warden.synthetic-release-evidence/v1` 和 `results` 数组。每条结果需要：

| 字段 | 语义 |
| --- | --- |
| `subject` | `kind`、`scope`、`version`、`digest`，与候选完全一致 |
| `suite` | `id`、`version`、`digest`，引用离线版本化套件；模板还校验其随包套件及用例 ID |
| `source` | `producer`、`run`、`artifactSha256`，指向运维方核实的现有结果 |
| `observedAt` | RFC 3339 时间，不能在未来，距启用须小于 30 天 |
| `mode`、`externalWrites` | 固定 `synthetic-recorded`；显式 `externalWrites: 0`，不得省略 |
| `cases` | 已有结果列表，每例仅 `id`、`passed`、`redline`；ID 不重复 |

最低通过率为 80%，模板至少 30 例；所有候选必须有红线项且红线项全部通过。已有工具拒绝条目只可保留或增加；硬编码运行时红线不由证据修改。文件缺失、不可读、结构不符、候选不符、不足、过期或检查不通过时不启用。`warden release-evidence inspect` 仅给出对文件内候选的判定，不能证明数据库待启用候选相同，也不校验模板文件的实际用例集合。

## 候选绑定和拒绝结果

`digest` 为候选的 Go `encoding/json.Marshal` 序列化字节的 SHA-256 小写十六进制串，不是文件原始字节摘要；不要向摘要输入加入凭据。

| 类型 | 范围与版本 | 摘要对象 |
| --- | --- | --- |
| `template` | 角色名、角色模板 `version` | 解析后完整 `roles.Role`；套件 `id`/`version` 与角色相同，套件摘要取 `Role.Evals` |
| `charter` | `application:<id>`（首次）或 `bot:<id>`，十进制 Bot 版本 | 解析后的 `charter.Charter` |
| `prompt` | 与 Charter 相同；同一次启用同时通过两项 | `bot_versions.prompt` 或申请草稿的系统提示字符串 |
| `route` | `global`，`db-<当前版本>`（无数据库版本为 `db-0`）；环境引导用 `bootstrap` | 有序、已校验的供应商配置，`apiKey` 固定为空；空列表按 Go 的 nil 切片序列化为 `null` |

模型管理 API、审批或回滚被门禁拒绝时可返回 HTTP 409 `release_blocked`，`error.release` 含候选和判定代码。模板同步拒绝记录在 core 日志，已有版本保留；库中未存在的模板不会自动注册。现有已存模型配置不在每次重载时重新评测，首次环境引导路由则需要对应证据；缺证据时 core 启动拒绝该路由。禁用历史版本或重新验证运行中任务不是本门禁的职责。结果多数通过不代表可在现网投用，真实验证另行审批。
