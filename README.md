# 🧩 Node-Configs

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/looomix/Node-Configs/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-4293-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/looomix/Node-Configs?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  Aggregates public proxy nodes and converts them into ready-to-import <b>Clash / mihomo</b> configs<br>
  Auto-updated every 12 hours · Last updated <b>2026-12-23 15:32</b><br>
  <sub>Latest TCP probe: 4042/4396 reachable (<b>92%</b>), 100 refused addresses removed</sub>
</p>

> **Please read the [Disclaimer](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md) before use.**
> This project only aggregates data and converts formats. It does not operate any nodes and charges no fees, and it provides **no warranty of any kind**;
> freely published nodes are operated by unknown third parties, which can log, tamper with, or inject into your traffic.
> **Do not use these nodes to sign in to online banking, payment systems, government services, corporate intranets, or any other sensitive system.**

## Subscription

Paste the link into your client's "Subscription / Remote Config" field.

| Client | Link | Notes |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) · [Mirror](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) | Nodes + proxy groups + direct rules for China |
| **v2rayN / v2rayNG** | [`AllProtocols.txt`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.txt) · [`base64`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.b64.txt) | Raw share links (also works with Karing / Hiddify) |
| **Light** (1903 nodes) | [`light.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/light.yaml) | hy2 / tuic / vless-reality only |
| **Low-latency** (200 nodes) | [`fast.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/fast.yaml) | Fastest nodes by the latest TCP handshake |

Nodes only, no rules: use [`proxies.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/proxies.yaml) as a `proxy-provider`.

> If `raw.githubusercontent.com` reports `EOF` / `connection reset`, switch to the mirror address in the table above.

## WARP MASQUE (separate subscription)

250 deduplicated Cloudflare WARP-over-MASQUE nodes (6 WARP accounts) live in their own [`warp-masque/`](https://github.com/looomix/Node-Configs/tree/main/warp-masque) folder: the raw source files (`sources/`), the normalized node pool (`pool.yaml`) and the generated files below are kept completely separate from the main subscription above.

| Purpose | Link | Notes |
|:---|:---|:---|
| **Clash / mihomo** (250 nodes) | [`warp-masque/config.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/warp-masque/config.yaml) · [Mirror](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/warp-masque/config.yaml) | Full config: 250 nodes + proxy groups + rules |
| Nodes only | [`warp-masque/proxies.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/warp-masque/proxies.yaml) · [Mirror](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/warp-masque/proxies.yaml) | Usable as a `proxy-provider` |
| Raw links | [`warp-masque/Masque.txt`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/warp-masque/Masque.txt) · [Mirror](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/warp-masque/Masque.txt) | `masque://` links for Shadowrocket / ClashMi |
| Split | [`warp-masque/split/masque-1.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/warp-masque/split/masque-1.yaml) | ≤300 nodes per file |

> Requires **mihomo ≥ 1.19.20** (`type: masque` has been parsed by stable kernels since v1.19.20; older kernels reject the file with `unsupported proxy type: masque`). MASQUE runs over QUIC/UDP and is not part of the TCP probe. The `private-key` inside these files is the WARP account credential — treat it as public.

## Client settings

- Port `7890`, control panel `127.0.0.1:9090`. Proxy groups: `🚀 Proxy` (manual node selection), `♻️ Auto` (global speed test picks the fastest), and region groups (such as `🇭🇰 HK`, shown only when a region has enough nodes).

> The config contains <b>269</b> `network: xhttp` nodes, which require mihomo ≥ 1.19 (Clash Verge Rev 1.7+ / FlClash 0.8+). Older versions will reject the entire config with `unsupported network`; switch to the light edition instead.

## Output files

| Path | Contents |
|:---|:---|
| `configs/clash/config.yaml` | Full config |
| `configs/clash/{light,fast}.yaml` | Light / low-latency editions |
| `configs/clash/proxies.yaml` | Nodes only; usable as a `proxy-provider` |
| `configs/clash/split/` | Split by protocol, ≤300 nodes per file |
| `configs/protocols/` | Raw share links grouped by protocol |
| `configs/status.json` · `configs/index.json` | Probe results · node and region statistics |
| `warp-masque/` | Separate WARP MASQUE pool: `sources/` raw inputs, `pool.yaml`, generated `config.yaml` · `proxies.yaml` · `Masque.txt` · `split/` (own subscription links, mihomo ≥ 1.19.20) |

## Update mechanism

Fetch `Files/urls.txt` → extract links using `Files/key.json` → parse and deduplicate → TCP probe → generate configs using the mihomo field whitelist. The separate WARP MASQUE folder (`warp-masque/`) is **not** touched by these scheduled runs: it is generated once from `warp-masque/pool.yaml` and only rebuilt on demand (`python Files/scrip.py --sync-masque`, or the `WARP MASQUE sync` workflow when `pool.yaml` changes).

Before every commit, `pytest`, `check_config.py`, and a real mihomo core load check are run; if any step fails, nothing is committed. If the number of working nodes drops by more than 40% from the previous run, the upstream sources are considered faulty and the run fails without writing any files.

## Disclaimer

**This project only aggregates public data and converts formats**: it does not operate, host, or provide any nodes or network channels, and charges no fees. All output is scraped from publicly available third-party sources on the internet and has not undergone any security audit.

This project is provided "as is", **without any express or implied warranty**, and does not guarantee that nodes are usable, safe, stable, or continuously updated. The alive ratio on this page and in `configs/status.json` is only the TCP handshake result of one probe point at one moment and **does not mean the nodes are usable**.

Use it only in **compliance with the laws and regulations of your jurisdiction (including those on cross-border networking and network security)**; you bear all consequences. This project is not intended for minors.

For the full terms — including intellectual property and redistribution restrictions, third-party source notices, security and privacy risk disclosures, limitation of liability and its legal boundaries, and notice-and-takedown procedures — see [`DISCLAIMER.md`](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md). **Accessing, cloning, subscribing to, or using this project constitutes acceptance of all of its terms.**

Please report issues via [Issues](https://github.com/looomix/Node-Configs/issues).
