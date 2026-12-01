# 🧩 Node-Configs

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/looomix/Node-Configs/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-3144-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/looomix/Node-Configs?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  聚合公开节点，转换成 <b>Clash / mihomo</b> 与 <b>sing-box</b> 可直接导入的配置<br>
  每 12 小时自动更新 · 最后更新 <b>2026-12-01 11:14</b><br>
  <sub>最近一次 TCP 探测：2937/3268 可连通（<b>90%</b>），已剔除 121 个拒绝连接的地址</sub>
</p>

## 订阅

把链接粘贴到客户端的「订阅 / 远程配置」即可。

| 客户端 | 链接 | 说明 |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) · [镜像](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) | 节点 + 策略组 + 国内直连规则 |
| **sing-box** | [`config.json`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/singbox/config.json) · [镜像](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/singbox/config.json) | mixed 入站 + selector / urltest |
| **v2rayN / v2rayNG**<br><sub>Karing · Hiddify</sub> | [`AllProtocols.txt`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.txt) · [`base64`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.b64.txt) | 原始分享链接 |
| **轻量版**（1401 节点） | [`light.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/light.yaml) · [`light.json`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/singbox/light.json) | 只含 hy2 / tuic / vless-reality |
| **低延迟**（200 节点） | [`fast.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/fast.yaml) · [`fast.json`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/singbox/fast.json) | 本次 TCP 握手最快的节点 |

只要节点、不要规则：Clash 用 [`proxies.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/proxies.yaml)（可作 `proxy-provider`），
sing-box 用 [`outbounds.json`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/singbox/outbounds.json)。

> 直连 `raw.githubusercontent.com` 失败（报 `EOF` / `connection reset`）时，
> 把链接开头的 `https://raw.githubusercontent.com/` 换成本表右列的 `https://gh-proxy.com/https://raw.githubusercontent.com/` 即可。

## 客户端设置

- **Clash / mihomo**：混合端口 `7890`，控制面板 `127.0.0.1:9090`。策略组选 `🚀 节点选择`（手动）或 `♻️ 自动选择`（每 5 分钟测速取最快）。
- **sing-box**：mixed 入站 `127.0.0.1:2080`（HTTP + SOCKS5），改端口见 `inbounds[0].listen_port`。

> 配置里有 <b>233</b> 个 `network: xhttp` 节点，需要 mihomo ≥ 1.19（Clash Verge Rev 1.7+ / FlClash 0.8+）。版本过低会因 `unsupported network` 拒绝加载整份配置，改用轻量版即可。

## 输出文件

| 路径 | 内容 |
|:---|:---|
| `configs/clash/config.yaml` | 完整配置 |
| `configs/clash/{light,fast}.yaml` | 轻量版 / 低延迟版 |
| `configs/clash/proxies.yaml` | 仅节点，可作 `proxy-provider` |
| `configs/clash/split/` | 按协议分片，每片 ≤300 节点 |
| `configs/singbox/config.json` | 完整配置 |
| `configs/singbox/{light,fast}.json` | 轻量版 / 低延迟版 |
| `configs/singbox/outbounds.json` | 仅出站，可合并进已有配置 |
| `configs/protocols/` | 原始分享链接，按协议分文件 |
| `configs/status.json` | 最近一次存活探测结果 |
| `configs/index.json` | 节点数、协议与地区分布 |

## 工作原理

1. 抓取 `Files/urls.txt` 中的源（支持 base64 订阅与 HTML 页面）；
2. 按 `Files/key.json` 的正则提取链接，去重、拆分粘连链接、纠正错标协议；
3. 解析成统一节点结构，按 `国旗 + 协议 + 序号` 重命名；
4. TCP 连通性探测，剔除端口拒绝与域名解析失败的地址；
5. 按 mihomo / sing-box 的白名单过滤字段，生成各份配置；
6. `pytest` + `check_config.py` + 真实内核（mihomo、sing-box）加载校验；
   任一步失败都不会提交。

可用节点数比上次下降超过 40% 时判定为上游异常，本次直接失败、不写入任何文件。

## 免责声明

本项目只做公开数据的聚合与格式转换，不托管、不提供、不保证任何节点。
节点均来自互联网公开来源，请在遵守所在地法律法规的前提下使用，风险自负。
问题请提交 [Issues](https://github.com/looomix/Node-Configs/issues)。
