# 未发布：P1 官方 MCP SDK

- 依赖锁定 `github.com/modelcontextprotocol/go-sdk v1.9.1`。该版本 LICENSE 说明项目正从 MIT 过渡至 Apache-2.0：新代码及已获重许可同意的贡献使用 Apache-2.0，未获同意的原 MIT 贡献仍使用 MIT；非规范文档为 CC-BY-4.0。分发时应遵循适用许可及通知要求。
- `/mcp` 使用有状态 Streamable HTTP，所有 POST、GET 和 DELETE 先经 Warden 用户认证。SDK 会话绑定认证用户 ID；每次请求重新认证，不能跨用户复用会话。空闲会话 30 分钟到期，重连需要重新初始化。
- 保留五个只读工具；`dispatch_mission` 和 `delegate_task` 仅返回 `direct_dispatch_blocked`，不得绕过 `plans` 和 `grants`。不暴露审批决策或命令执行。
- 协议版本由 SDK 协商。HTTP 断连对旧协议在途调用的取消不保证；客户端应发送 MCP 取消通知。未配置事件存储，不提供 SSE 事件重放。
