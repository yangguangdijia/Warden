# Linux systemd 安装

这些单元适用于独立 PostgreSQL 和 Linux 二进制部署。首次启动时 core 在 `/var/lib/warden`（StateDirectory）写入初始管理员密码文件。

1. 创建无登录权限的系统用户和组 `warden`，安装编译的 `warden` 到 `/usr/local/bin/warden`，并将仓库的 `roles/` 安装到只读目录 `/opt/warden/roles`。
2. 将示例复制到 `/etc/warden/warden.env`，设为 root 所有且权限 0600，填写数据库 URL、独立的服务令牌及至少 32 字符的 broker 主密钥。该文件被四个服务共享，应限制主机访问；保留主密钥用于恢复。
3. 把单元复制到 `/etc/systemd/system/`，运行 `systemctl daemon-reload`，再 `systemctl enable --now warden-core warden-gateway warden-broker`。core 启动时迁移数据库；确认 PostgreSQL 可达后检查 `systemctl status` 和 `curl -f http://127.0.0.1:8080/healthz`。
4. 只有专用沙箱主机需要并经过风险审批时才启用 `warden-sandboxd`。它依赖 Docker socket 和沙箱镜像，访问 Docker socket 等同宿主机级权限；按实际 socket 组配置权限并单独评估隔离。默认不启用。

默认绑定本机回环，HTTPS 代理及防火墙需另行配置。若服务分布在多机，调整地址和 URL，并建立受保护的私网；不要直接暴露内部端口。升级、备份与回退见 [运行手册](../RUNBOOK.md)。
