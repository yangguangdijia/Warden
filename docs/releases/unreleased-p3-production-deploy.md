# 未发布：生产部署资产

- 新增 Linux systemd 单元与安装说明、Helm Chart 和网络隔离策略。
- 新增 PostgreSQL 备份、校验、恢复和回退辅助脚本，及部署演练手册。
- 自动化验证覆盖静态安全基线，并在具备工具和数据库的环境下运行模板渲染及备份恢复演练。

真实 Linux systemd、Docker 沙箱和 Kubernetes 集群仍须在目标环境单独验收；这些资产不构成生产就绪保证。
