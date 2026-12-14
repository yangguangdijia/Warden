# 未发布：可选 Mem0 召回

- 默认关闭；配置 `WARDEN_MEM0_URL` 后，带 `q` 的召回使用自托管 Mem0 `POST /search`，按 scope 哈希派生的 `user_id` 隔离，并以结果的 `metadata.warden_memory_id` 和 `metadata.content_sha256` 与 Warden 权威有效记忆求交。返回内容始终来自 Warden。
- 侧车异常（包括超时、非 2xx、畸形响应、过大响应或重定向）关闭该次召回，返回空列表和降级状态。授权和治理写入仍由 Warden 负责。
- Go 适配器提供官方 `POST /memories` 和 `DELETE /memories/{id}` 调用，但治理操作不自动同步侧车；部署者需提供可信索引及删除流程并保存 Mem0 ID 映射。删除同步失败不影响 Warden 过滤，但侧车仍可能保留原文，不能声称物理删除或自动清理。
- Compose 的可选 `mem0` profile 仅连接内部 control 网络，不发布端口，显式禁用遥测和外部模型密钥。镜像为不可用占位符，部署者须指定已审核、digest 固定的镜像并提供内网本地 LLM、embedder 和向量存储（如 pgvector）；它们并未在本 Compose 内实现。
- 本机没有 Docker 或 PostgreSQL，没有验收真实 Mem0 容器和其内部依赖。PG17 CI 覆盖真实数据库及按官方 REST 契约构造的 mock 侧车，不代表真实容器已验收。
