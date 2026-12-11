# 未发布：SandboxProvider 与沙箱对账（开发中）

本变更仍是本地开发稿，尚未达到 P0-5 验收，不应部署到生产环境。

- `core/sandbox` 定义沙箱接口；gateway 注入接口，默认使用 sandboxd HTTP 适配器。
- 新增容器持久所有权记录、沙箱预登记和强制宿主机锁。对账与重启恢复仍在集成和验证，未知、历史及存在未确认 Docker 操作的资源必须隔离，不应猜测回收。
- 同一 Docker Engine 的所有 sandboxd 必须使用同一个宿主机锁文件对象；路径相同但各自使用不同卷并不能互斥。绕过此锁直接访问 Docker 的进程不受保护。锁也不能证明 Docker Engine 已完成已发出的请求。
- sandboxd 需要 `WARDEN_DATABASE_URL`、`WARDEN_SANDBOX_LOCK_PATH`、数据库网络和 Docker socket 访问；Docker socket 属于宿主机级权限。Compose 包含锁卷配置，真实启动尚未验证。
- 本机没有真实 Docker 或 PostgreSQL 17。本地替身测试不能替代真实隔离、重启恢复和多进程验证；数据库相关测试在未设置 `WARDEN_TEST_DATABASE_URL` 时跳过。
