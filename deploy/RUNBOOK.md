# Warden 部署、备份恢复与回退手册

## 适用范围和前提

Compose 配置为 `deploy/compose.yml`（PG17，数据库和用户默认均为 `warden`）；Linux 二进制服务安装见 [systemd 指南](systemd/README.md)，Helm 资产位于 `helm/warden/`。生产前必须按现场审核密钥、网络、镜像、资源限制及沙箱权限。sandboxd 的 Docker socket 是宿主机级权限；不要未经审批启用。core 启动会执行数据库迁移。

以下脚本使用 Bash、PostgreSQL 客户端工具、GNU `sha256sum`；在可信 Linux 主机执行，客户端版本须兼容服务端（例如 PG17 使用 PG17 客户端）。通过环境变量 `WARDEN_DATABASE_URL` 指定备份源，`TARGET_DATABASE_URL` 指定恢复目标。使用受限权限的 `.pgpass` 提供密码和 TLS；不要在 URL 内放密码，避免进程参数、环境或日志泄漏。脚本不会主动打印 URL，但数据库客户端通过进程参数接收它；应在可信主机运行。确认 URL 指向预期实例。脚本不会自动从 Compose 容器导出数据库。

## 备份与验证

1. 确认实例、数据库和备份窗口，准备受限访问、加密、异地保存的位置；确认磁盘容量及保留策略。
2. 设置 `WARDEN_DATABASE_URL`（不含密码），配置 `.pgpass` 和 TLS。备份用户应具备完整读取权限。
3. 运行 `bash deploy/scripts/backup.sh --output /secure/backups`。输出目录必须已存在；脚本在其中新建 UTC 时间戳目录 `warden-YYYYMMDDTHHMMSSZ`，写入 `backup.dump` 与 `SHA256SUMS`，同秒重名会拒绝覆盖。失败目录没有有效清单，应检查后人工移除或隔离，不要当成成功备份。
4. 运行 `bash deploy/scripts/restore.sh --backup /secure/backups/warden-YYYYMMDDTHHMMSSZ --verify-only`。这只检查 SHA256 和归档目录结构，不证明数据可恢复、来源可信或业务一致。校验和并非签名：应通过独立可信渠道保护清单与备份，禁止恢复不可信归档（归档可包含任意 SQL）。备份不含集群级角色、表空间及外部系统；另行备份加密主密钥、配置、镜像、角色及相关外部数据，并保护敏感内容。

## 恢复演练和切换

1. 在隔离的目标实例创建专用空数据库和所需角色、扩展，限制连接和写入；显式设置 `TARGET_DATABASE_URL`（不含密码），核对实例和库名。不要指向生产现有库。验证清单来自可信渠道。
2. 执行 `bash deploy/scripts/restore.sh --backup /secure/backups/warden-YYYYMMDDTHHMMSSZ --confirm warden_restore`。脚本核对实际数据库名与确认值，拒绝系统库及含用户对象的库；然后使用 `--clean --if-exists` 和单事务恢复。这不是对所有非空对象的完整检测；检查和恢复是不同连接，不能防止并发写入。必须自行保证目标专用、空闲；失败后检查目标状态，不要盲目重试。
3. 在隔离环境用兼容版本启动 core，检查迁移结果、关键业务数据以及审计链 `audit.Verify`；按现场操作规范验证凭据能否用原 `WARDEN_BROKER_KEY` 解密。脚本不执行这些验证。记录耗时、恢复点和演练证据。
4. 切换前冻结写入、核对恢复点和可接受的数据丢失窗口，批准维护窗口及回切方案。仅校验备份并不授权切换。

## 升级与回退检查清单

- 记录当前二进制、不可变镜像 digest、Helm revision、配置与密钥版本；保留已验证备份，确认旧版与当前数据库 schema 的兼容性。
- 先用默认 dry-run（亦可显式指定 `--dry-run`） 检查脚本打印的命令。`--execute --confirm TARGET` 才执行；确认仅约束指定目标，不代替变更审批。
- systemd：先人工验证并安装旧二进制至对应单元 `ExecStart` 路径，再运行 `bash deploy/scripts/rollback.sh --dry-run --mode systemd warden-core` 预览；执行时将 `--dry-run` 替换为 `--execute --confirm warden-core`。脚本只重启指定单元，不替换二进制或处理依赖。
- Compose：准备并审核包含旧 digest 的完整 Compose 文件与 env 文件；例如 `bash deploy/scripts/rollback.sh --dry-run --mode compose /secure/rollback.yml /secure/warden.env core registry.example/warden@sha256:<digest>`。执行时将 `--dry-run` 替换为 `--execute --confirm core`，脚本核对渲染镜像并仅重建所选服务，不更改 PostgreSQL 卷；涉及多个服务须逐个审核与执行。
- Helm：先 `helm history RELEASE -n NAMESPACE` 核实旧 revision、集群和上下文；`bash deploy/scripts/rollback.sh --dry-run --mode helm NAMESPACE RELEASE REVISION` 预览，执行时将 `--dry-run` 替换为 `--execute --confirm RELEASE`。Helm 回退可能改变该 release 的多个资源；检查渲染结果和权限。
- 回退应用不回退数据库迁移。旧版不兼容当前 schema 时停止，制定经批准的数据库恢复方案；恢复会丢失备份后的数据，禁止自动覆盖线上库。验证健康、业务、审计链和外部依赖，记录结果与观察期。

## 验证边界

脚本和部署配置的存在不代表真实生产验收。实际 PG17 备份、恢复、迁移和 `audit.Verify` 结果以执行环境及 CI 的具体日志为准；未取得成功证据前不得声称演练通过。真实 Linux systemd 主机、Docker 沙箱、真实 Kubernetes/kind 集群及灾备切换均需现场独立验证。
