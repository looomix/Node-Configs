# 🧩 Node-Configs

[English](README.md) | **简体中文** | [繁體中文](README.zh-TW.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | [Português](README.pt.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [हिन्दी](README.hi.md) | [🌐 Auto](https://looomix.github.io/Node-Configs/)

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/looomix/Node-Configs/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-10230-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/looomix/Node-Configs?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  聚合公开代理节点，转换为一键导入的 <b>Clash / mihomo</b> 配置<br>
  每 12 小时自动更新 · 最后更新 <b>2027-01-01 14:26</b><br>
  <sub>最新 TCP 探测：10411 个中 10038 个可连通（<b>96%</b>），剔除 177 个拒连地址</sub>
</p>

> **使用前请先阅读[免责声明](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md)。**
> 本项目仅聚合数据并转换格式，不运营任何节点、不收取任何费用，且**不提供任何形式的担保**；
> 公开节点由未知第三方运营，可能记录、篡改或注入你的流量。
> **请勿使用这些节点登录网银、支付系统、政务服务、企业内网或其他任何敏感系统。**

## 订阅

把链接粘贴到客户端的“订阅 / 远程配置”栏即可。

| 客户端 | 链接 | 说明 |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) · [Mirror](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) | 节点 + 代理组 + 国内直连规则 |
| **v2rayN / v2rayNG** | [`AllProtocols.txt`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.txt) · [`base64`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.b64.txt) | 原始分享链接（也支持 Karing / Hiddify） |
| **轻量版** (3110) | [`light.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/light.yaml) | 仅 hy2 / tuic / vless-reality |
| **低延迟** (200) | [`fast.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/fast.yaml) | 按最近一次 TCP 握手挑选的最快节点 |

只要节点、不要规则：把 [`proxies.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/proxies.yaml) 用作 `proxy-provider`。

> 如果 `raw.githubusercontent.com` 报 `EOF` / `connection reset`，请改用上表中的镜像地址。

## 客户端设置

- 端口 `7890`，控制面板 `127.0.0.1:9090`。代理组：`🚀 Proxy`（手动选节点）、`♻️ Auto`（全局测速自动选最快）、以及地区组（如 `🇭🇰 HK`，节点足够时才显示）。

> 配置中包含 <b>588</b> 个 `network: xhttp` 节点，需要 mihomo ≥ 1.19（Clash Verge Rev 1.7+ / FlClash 0.8+）；旧版内核会因 `unsupported network` 拒绝整个配置，请改用轻量版。

## 输出文件

| 路径 | 内容 |
|:---|:---|
| `configs/clash/config.yaml` | 完整配置 |
| `configs/clash/{light,fast}.yaml` | 轻量版 / 低延迟版 |
| `configs/clash/proxies.yaml` | 仅节点，可用作 `proxy-provider` |
| `configs/clash/split/` | 按协议拆分，每文件 ≤300 个节点 |
| `configs/protocols/` | 按协议分组的原始分享链接 |
| `configs/status.json` · `configs/index.json` | 探测结果 · 节点与地区统计 |

## 更新机制

抓取 `Files/urls.txt` → 用 `Files/key.json` 提取链接 → 解析去重 → TCP 探测 → 按 mihomo 字段白名单生成配置。

> WARP MASQUE（`type: masque`）节点通过私有端点单独分发，**不包含**在本仓库中；本仓库不抓取、不托管任何 MASQUE 数据。

每次提交前都会运行 `pytest`、`check_config.py` 和真实 mihomo 内核加载校验，任何一步失败都不会提交。若可用节点数比上一次下降超过 40%，则判定上游源异常，本次运行失败且不写入任何文件。

## 免责声明

**本项目仅聚合公开数据并转换格式**：不运营、不托管、不提供任何节点或网络通道，也不收取任何费用。所有输出均抓取自互联网公开第三方来源，未经任何安全审计。

本项目按“现状”提供，**不提供任何明示或暗示的担保**，不保证节点可用、安全、稳定或持续更新。本页及 `configs/status.json` 中的存活率仅代表单一探测点某一时刻的 TCP 握手结果，**不代表节点可用**。

请在**遵守你所在司法管辖区法律法规（包括跨境联网与网络安全相关规定）**的前提下使用，一切后果由使用者自行承担。本项目不面向未成年人。

完整条款——包括知识产权与再分发限制、第三方来源声明、安全与隐私风险披露、责任限制及其法律边界、通知与下架流程——见 [`DISCLAIMER.md`](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md)。**访问、克隆、订阅或使用本项目即视为接受其全部条款。**

问题反馈请走 [Issues](https://github.com/looomix/Node-Configs/issues)。

---

<sub>各语言版本由机器翻译生成，如有歧义以英文版为准。</sub>
