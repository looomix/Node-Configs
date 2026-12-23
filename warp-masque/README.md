# WARP MASQUE（私有分发说明）

本目录在公开仓库中只保留这份说明。WARP MASQUE 节点池（含 `private-key`）、原始导出文件和生成的订阅配置**不再存放在公开仓库**，改由私有网关分发：

- 网关：Cloudflare Worker（`type: masque` 的完整配置 / 仅节点 / `masque://` 链接 / 拆分文件），通过带访问密钥的私有地址提供，非授权路径一律 404；
- 节点数据：仅保存在 Cloudflare KV 与仓库维护者的本地私有目录中；
- 本仓库的定时任务（每 12 小时抓取并生成 `configs/`）不涉及也不包含任何 MASQUE 数据。

## 客户端要求

- 需要 **mihomo ≥ 1.19.20**（稳定版自 v1.19.20 起解析 `type: masque`；更旧内核会拒绝整个配置并报 `unsupported proxy type: masque`）；
- MASQUE 走 QUIC/UDP，不参与 TCP 探测。

## 安全说明

- 私有订阅地址请勿提交到本仓库、Issue 或公开聊天；访问密钥轮换后旧地址立即失效。
- 本仓库历史提交中曾出现过旧 WARP 账号的 `private-key`，这些凭据应视为已公开并已作废，请勿继续使用。