# 🧩 Node-Configs

[English](README.md) | [简体中文](README.zh-CN.md) | **繁體中文** | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | [Português](README.pt.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [हिन्दी](README.hi.md) | [🌐 Auto](https://looomix.github.io/Node-Configs/)

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/looomix/Node-Configs/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-10230-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/looomix/Node-Configs?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  彙整公開代理節點，轉換為一鍵匯入的 <b>Clash / mihomo</b> 設定<br>
  每 12 小時自動更新 · 最後更新 <b>2027-01-01 14:26</b><br>
  <sub>最新 TCP 探測：10411 個中 10038 個可連線（<b>96%</b>），剔除 177 個拒連位址</sub>
</p>

> **使用前請先閱讀[免責聲明](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md)。**
> 本專案僅彙整資料並轉換格式，不營運任何節點、不收費，且**不提供任何形式的擔保**；
> 公開節點由未知第三方營運，可能記錄、竄改或注入你的流量。
> **請勿使用這些節點登入網路銀行、支付系統、政府服務、企業內網或其他任何敏感系統。**

## 訂閱

將連結貼到用戶端的「訂閱 / 遠端設定」欄位即可。

| 用戶端 | 連結 | 說明 |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) · [Mirror](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) | 節點 + 代理群組 + 國內直連規則 |
| **v2rayN / v2rayNG** | [`AllProtocols.txt`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.txt) · [`base64`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.b64.txt) | 原始分享連結（亦支援 Karing / Hiddify） |
| **輕量版** (3110) | [`light.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/light.yaml) | 僅 hy2 / tuic / vless-reality |
| **低延遲** (200) | [`fast.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/fast.yaml) | 依最近一次 TCP 握手挑選的最快節點 |

只要節點、不要規則：將 [`proxies.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/proxies.yaml) 用作 `proxy-provider`。

> 若 `raw.githubusercontent.com` 出現 `EOF` / `connection reset`，請改用上表中的鏡像位址。

## 用戶端設定

- 連接埠 `7890`，控制面板 `127.0.0.1:9090`。代理群組：`🚀 Proxy`（手動選節點）、`♻️ Auto`（全域測速自動選最快）、以及地區群組（如 `🇭🇰 HK`，節點足夠時才顯示）。

> 設定包含 <b>588</b> 個 `network: xhttp` 節點，需要 mihomo ≥ 1.19（Clash Verge Rev 1.7+ / FlClash 0.8+）；舊版核心會因 `unsupported network` 拒絕整份設定，請改用輕量版。

## 輸出檔案

| 路徑 | 內容 |
|:---|:---|
| `configs/clash/config.yaml` | 完整設定 |
| `configs/clash/{light,fast}.yaml` | 輕量版 / 低延遲版 |
| `configs/clash/proxies.yaml` | 僅節點，可用作 `proxy-provider` |
| `configs/clash/split/` | 依協定拆分，每檔 ≤300 個節點 |
| `configs/protocols/` | 依協定分組的原始分享連結 |
| `configs/status.json` · `configs/index.json` | 探測結果 · 節點與地區統計 |

## 更新機制

抓取 `Files/urls.txt` → 以 `Files/key.json` 擷取連結 → 解析去重 → TCP 探測 → 依 mihomo 欄位白名單產生設定。

> WARP MASQUE（`type: masque`）節點透過私有端點另行分發，**不包含**在本倉庫中；本倉庫不抓取、不託管任何 MASQUE 資料。

每次提交前都會執行 `pytest`、`check_config.py` 與真實 mihomo 核心載入檢查，任一步失敗即不提交。若可用節點數較上次下降超過 40%，視為上游來源異常，本次執行失敗且不寫入任何檔案。

## 免責聲明

**本專案僅彙整公開資料並轉換格式**：不營運、不託管、不提供任何節點或網路通道，亦不收費。所有輸出皆擷取自網際網路公開第三方來源，未經任何安全稽核。

本專案依「現狀」提供，**不提供任何明示或默示的擔保**，不保證節點可用、安全、穩定或持續更新。本頁與 `configs/status.json` 的存活率僅為單一探測點某一時刻的 TCP 握手結果，**不代表節點可用**。

請在**遵守你所在司法管轄區法律法規（含跨境聯網與網路安全相關規定）**的前提下使用，一切後果由使用者自行承擔。本專案不適用於未成年人。

完整條款——包含智慧財產權與再分發限制、第三方來源聲明、安全與隱私風險揭露、責任限制及其法律邊界、通知與下架程序——請見 [`DISCLAIMER.md`](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md)。**存取、複製、訂閱或使用本專案即視為接受其全部條款。**

問題回報請至 [Issues](https://github.com/looomix/Node-Configs/issues)。

---

<sub>各語言版本由機器翻譯產生，如有歧義以英文版為準。</sub>
