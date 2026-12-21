# 🧩 Node-Configs

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/looomix/Node-Configs/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-4329-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/looomix/Node-Configs?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  聚合公开节点，转换成 <b>Clash / mihomo</b> 可直接导入的配置<br>
  每 12 小时自动更新 · 最后更新 <b>2026-12-22 04:59</b><br>
  <sub>最近一次 TCP 探测：4147/4435 可连通（<b>94%</b>），已剔除 101 个拒绝连接的地址</sub>
</p>

> **使用前请先阅读 [免责声明](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md)。**
> 本项目只做数据聚合与格式转换，不运营节点、不收取费用、**不作任何担保**；
> 无偿公开的节点由未知第三方运营，其运营者可记录、篡改、注入你的流量。
> **请勿通过此类节点登录网上银行、支付、政务、企业内网等敏感系统。**

## 订阅

把链接粘贴到客户端的「订阅 / 远程配置」即可。

| 客户端 | 链接 | 说明 |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) · [镜像](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) | 节点 + 策略组 + 国内直连规则 |
| **v2rayN / v2rayNG** | [`AllProtocols.txt`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.txt) · [`base64`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.b64.txt) | 原始分享链接（Karing / Hiddify 同样可用） |
| **轻量版**（1750 节点） | [`light.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/light.yaml) | 只含 hy2 / tuic / vless-reality |
| **低延迟**（200 节点） | [`fast.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/fast.yaml) | 本次 TCP 握手最快的节点 |

只要节点、不要规则：用 [`proxies.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/proxies.yaml) 作 `proxy-provider`。

> `raw.githubusercontent.com` 报告 `EOF` / `connection reset` 时，换成上表的镜像地址。

## 客户端设置

- 端口 `7890`，控制面板 `127.0.0.1:9090`。策略组：`🚀 节点选择`（手动选节点）、`♻️ 自动选择`（全局测速取最快）、地区组（`🇭🇰 HK` 这类，节点够多时才会出现）。

> 配置里有 <b>244</b> 个 `network: xhttp` 节点，需要 mihomo ≥ 1.19（Clash Verge Rev 1.7+ / FlClash 0.8+）。版本过低会因 `unsupported network` 拒绝加载整份配置，改用轻量版即可。

## 输出文件

| 路径 | 内容 |
|:---|:---|
| `configs/clash/config.yaml` | 完整配置 |
| `configs/clash/{light,fast}.yaml` | 轻量版 / 低延迟版 |
| `configs/clash/proxies.yaml` | 仅节点，可作 `proxy-provider` |
| `configs/clash/split/` | 按协议分片，每片 ≤300 节点 |
| `configs/protocols/` | 按协议拆分的原始分享链接 |
| `configs/status.json` · `configs/index.json` | 探测结果 · 节点与地区统计 |

## 更新机制

抓取 `Files/urls.txt` → 按 `Files/key.json` 提取链接 → 解析去重 → TCP 探测 → 按 mihomo 字段白名单生成配置。

每次提交前跑 `pytest`、`check_config.py` 和真实 mihomo 内核加载校验，任一步失败都不提交；可用节点比上次下降超过 40% 时判定上游异常，本次直接失败、不写入任何文件。

## 免责声明

**本项目仅做公开数据的聚合与格式转换**：不运营、不托管、不提供任何节点或网络通道，不收取任何费用。输出内容全部抓取自互联网第三方公开来源，未经任何安全审计。

本项目按「现状」提供，**不作任何明示或默示担保**，不保证节点可用、安全、稳定或持续更新；本页与 `configs/status.json` 中的存活率仅为某一探测点在该时刻的 TCP 握手结果，**不等于节点可用**。

请在**遵守所在地法律法规（含跨境联网与网络安全相关规定）**的前提下使用，全部后果由使用者自行承担。本项目不面向未成年人。

完整条款——包括知识产权与再分发限制、第三方来源说明、安全与隐私风险告知、责任限制及其法定边界、通知与删除流程——见 [`DISCLAIMER.md`](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md)。**访问、克隆、订阅或使用即视为接受该文件全部内容。**

问题请提交 [Issues](https://github.com/looomix/Node-Configs/issues)。
