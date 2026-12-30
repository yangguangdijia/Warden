# 岗位模板预览，未启用

提供四种独立于运行时模板目录的预览：值班助手、巡检员、发布助手和 DBA 助手。既有 `k8s-troubleshooter`、`code-reviewer`、Bot 申请和发布门禁均不变。预览不是申请或执行授权，不创建 Bot、任务、触发器、影子期或评测记录，也不调用模型、工具、数据库诊断或第三方系统。

| 接口 | 输入与行为 |
| --- | --- |
| `GET /api/role-templates` | 返回四种内置预览的名称、版本、类型化参数、触发标签与风险约束。 |
| `POST /api/role-templates/{name}/preview` | JSON 含 `name`（草稿 Bot 名）、`version`、`trigger`、`params`、可选 `tools`；`params.resource` 为已确认且归属申请人授权范围的环境地图资源 ID，`params.mode` 取模板枚举，`params.note` 为可选纯文本（不写入 Charter 或提示）。`tools` 只能删除能力；默认采用该岗位允许的只读工具。 |
| `POST /api/role-templates/bundles/verify` | 管理员或安全角色提交 gzip 压缩的 tar 原始字节；验证签名、内容摘要及只读模板约束，不导入。 |
| `POST /api/role-templates/{name}/compare` | 同样提交受信签名包，与同岗位内置版本比较工具、参数、入口、预算与 playbook；可加 `?bot=<id>` 读取同岗位且可见 Bot 的当前影子状态。候选始终未开始影子期；未来若更换生效版本，仍须走审批与现有影子期流程。 |

所有 Charter 预览均固定为 L0/S0，禁止变更、自动批准、跨 Bot 委派和沙箱出站；资源范围由环境地图与申请人权限共同确定，不能通过提交任意文本增加权限。DBA 无已登记诊断工具，只返回无工具的提案对象，不产生可被运行时接纳的 Charter。发布推进、回滚、扩缩容和 SQL 变更仅列为人工边界，未实现执行或触发接线。候选预览不替代评测或审批。没有模板安装、自动升级、签发或持久版本目录。

## 签名包契约

大小不超过 1 MiB，解压读取上限 4 MiB；只支持三个普通文件：`manifest.json`、`manifest.sig`、`template.json`。不提取到文件系统，不允许目录、链接、额外条目、重复条目或追加压缩成员。

`manifest.json` 字段是 `schema`（固定 `warden.role-template-bundle/v1`）、`name`、`version`、`signer`、`files`（唯一键 `template.json`，值为原始字节 SHA-256 小写十六进制）。`template.json` 为 `warden.role-template/v2` 结构，可参照列表返回的 `Template`；内部名称和版本应等于清单。`manifest.sig` 为对 `manifest.json` 精确原始字节所作 Ed25519 签名的标准 Base64。服务只从部署端 `WARDEN_TEMPLATE_TRUSTED_KEYS` 读取 JSON 对象（签名者标识 → 标准 Base64 公钥），请求不能修改信任根。不接受未签名包，也不生成签名或使用私钥。验证成功仅证明完整性、信任来源和静态预览约束，不代表发布已批准。
