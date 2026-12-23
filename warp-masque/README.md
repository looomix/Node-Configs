# WARP MASQUE（独立订阅）

本文件夹收拢全部 WARP MASQUE 相关内容，与仓库主订阅（`configs/`）完全分开：

```
warp-masque/
├── sources/                 原始源文件（9 个附件，原样保存）
├── pool.yaml                归一化去重后的 250 个节点池（Files/scrip.py 的输入）
├── config.yaml              生成：Clash / mihomo 完整配置（250 节点 + 代理组 + 规则）
├── proxies.yaml             生成：仅节点，可用作 proxy-provider
├── split/masque-1.yaml      生成：按协议拆分（≤300 节点/文件）
├── Masque.txt               生成：250 条 masque:// 链接（Shadowrocket / ClashMi）
└── index.json               生成：节点数、更新时间等元数据
```

## 订阅链接

| 用途 | 链接 |
|:---|:---|
| Clash / mihomo 完整配置 | `https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/warp-masque/config.yaml` |
| 仅节点（proxy-provider） | `https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/warp-masque/proxies.yaml` |
| 原始 `masque://` 链接 | `https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/warp-masque/Masque.txt` |
| 拆分文件 | `https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/warp-masque/split/masque-1.yaml` |

## 节点从哪里来

| 源文件（`sources/`） | 节点 | 说明 |
|:---|:---:|:---|
| `warp-masque.yaml` | 57 | mihomo 配置，账号 1 |
| `warp-masque (1).yaml` | 57 | mihomo 配置，账号 2 |
| `opera-masque.yaml` | 57 | 只取 `type: masque` 底座节点；627 个 Opera `type: http` 套娃节点未纳入（匿名凭据会过期，且依赖 `dialer-proxy` 链） |
| `MASQUE-To-Clash-H3.yaml` | 43 | 社区端点（m2c 转换产物，已清理 tab 后解析） |
| `usque-config.txt` | 20 | 解码 `#sub=` 的 base64 mihomo 配置，账号 5 |
| `MASQUE-To-Xray-H3 (1).json` | 16 | Xray `masque` outbound，账号 6 |
| `warp-masque-shadowrocket (1).txt` | 0 新增 | 56 条 `masque://` 与 `warp-masque (1).yaml` 去重后全部重复 |
| `usque-config.json` / `usque-config (1).json` | — | 只是账号凭据（与两个 `warp-masque*.yaml` 同账号），未参与节点生成 |

去重键：`(server, port, private-key, sni, uri)`；合计 **250** 个节点、6 个 WARP 账号。

## 核对过的事实

- mihomo **稳定版自 v1.19.20 起**解析 `type: masque`（不再只有 Alpha 支持）；`h2` 需要 v1.19.24+，`h3-l4proxy` 需要 v1.19.28+。`mihomo -t` 对生成的 `config.yaml` 在 v1.19.34 与 Alpha 上均通过。
- mihomo 遇到未知的代理类型 / 字段值会拒绝整个配置，因此生成器只输出其 `MasqueOption` 白名单字段：`private-key, public-key, ip, ipv6, uri, sni, mtu, udp, network, congestion-controller, remote-dns-resolve, dns`。
- MASQUE 走 QUIC/UDP，`Files/health.py` 的 TCP 探测会跳过这些节点（`probe_skipped`），不会误删。

## 更新方式（静态产物，按需重建）

主流程每 12 小时抓取并重写 `configs/` 时**不会触碰本目录**：`config.yaml`、`proxies.yaml`、`split/`、`Masque.txt`、`index.json` 都是基于 `pool.yaml` 一次生成后长期可用的静态文件。只有两种情况会重建：

- 你修改了 `warp-masque/pool.yaml` 并推送 → 自动触发 `WARP MASQUE sync` 工作流（只提交本目录）；
- 在 Actions 里手动运行 `WARP MASQUE sync`，或本地执行 `python Files/scrip.py --sync-masque`。

## ⚠️ 凭据说明

`private-key` 就是 WARP 账号凭据：能读到订阅的人都能使用同一 WARP 账号。仓库是公开的，这些 key 也会公开。要轮换或缩减节点池，直接改 `pool.yaml`（保持字段名不变）即可；删掉 `pool.yaml` 后脚本不再生成任何 masque 产物。