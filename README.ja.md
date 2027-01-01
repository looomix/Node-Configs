# 🧩 Node-Configs

[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | [Português](README.pt.md) | **日本語** | [한국어](README.ko.md) | [Русский](README.ru.md) | [हिन्दी](README.hi.md) | [🌐 Auto](https://looomix.github.io/Node-Configs/)

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/looomix/Node-Configs/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-10230-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/looomix/Node-Configs?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  公開プロキシノードを集約し、すぐにインポートできる <b>Clash / mihomo</b> 設定に変換します<br>
  12 時間ごとに自動更新 · 最終更新 <b>2027-01-01 14:26</b><br>
  <sub>最新の TCP プローブ：10411 件中 10038 件到達可能（<b>96%</b>）、拒否された 177 件を削除</sub>
</p>

> **使用前に[免責事項](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md)をお読みください。**
> 本プロジェクトはデータの集約と形式変換のみを行います。ノードの運営や料金徴収は行わず、**いかなる保証も提供しません**。
> 公開ノードは不特定の第三者が運営しており、通信の記録・改ざん・注入を行う可能性があります。
> **オンラインバンキング、決済システム、行政サービス、社内ネットワークなどの重要なシステムへのログインには使用しないでください。**

## サブスクリプション

リンクをクライアントの「サブスクリプション / リモート設定」欄に貼り付けてください。

| クライアント | リンク | 備考 |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) · [Mirror](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) | ノード + プロキシグループ + 中国向け直接ルール |
| **v2rayN / v2rayNG** | [`AllProtocols.txt`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.txt) · [`base64`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.b64.txt) | 生のシェアリンク（Karing / Hiddify でも動作） |
| **ライト** (3110) | [`light.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/light.yaml) | hy2 / tuic / vless-reality のみ |
| **低遅延** (200) | [`fast.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/fast.yaml) | 直近の TCP ハンドシェイクで最速のノード |

ノードのみ・ルールなし：[`proxies.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/proxies.yaml) を `proxy-provider` として利用してください。

> `raw.githubusercontent.com` が `EOF` / `connection reset` を返す場合は、上表のミラーアドレスを使用してください。

## クライアント設定

- ポート `7890`、コントロールパネル `127.0.0.1:9090`。グループ：`🚀 Proxy`（手動選択）、`♻️ Auto`（全体速度テストで最速を自動選択）、地域グループ（例：`🇭🇰 HK`、十分なノードがある場合のみ表示）。

> 設定には <b>588</b> 個の `network: xhttp` ノードが含まれており、mihomo ≥ 1.19（Clash Verge Rev 1.7+ / FlClash 0.8+）が必要です。旧バージョンは `unsupported network` で設定全体を拒否します。ライト版を使用してください。

## 出力ファイル

| パス | 内容 |
|:---|:---|
| `configs/clash/config.yaml` | 完全な設定 |
| `configs/clash/{light,fast}.yaml` | ライト版 / 低遅延版 |
| `configs/clash/proxies.yaml` | ノードのみ（`proxy-provider` として利用可能） |
| `configs/clash/split/` | プロトコル別に分割、1 ファイル ≤300 ノード |
| `configs/protocols/` | プロトコル別の生シェアリンク |
| `configs/status.json` · `configs/index.json` | プローブ結果 · ノードと地域の統計 |

## 更新の仕組み

`Files/urls.txt` を取得 → `Files/key.json` でリンクを抽出 → 解析と重複排除 → TCP プローブ → mihomo のフィールドホワイトリストで設定を生成。

> WARP MASQUE（`type: masque`）ノードはプライベートなエンドポイントで別途配布されており、このリポジトリには**含まれていません**。ここでは GitHub から取得・配信することはありません。

コミット前に毎回 `pytest`、`check_config.py`、実際の mihomo コアによる読み込みチェックが実行され、失敗した場合はコミットされません。動作ノード数が前回より 40% 以上減少した場合、上流のソースに異常があると判断され、ファイルを書き込まずに実行が失敗します。

## 免責事項

**本プロジェクトは公開データの集約と形式変換のみを行います**：ノードやネットワーク経路の運営・ホスティング・提供は一切行わず、料金も徴収しません。すべての出力はインターネット上の公開第三者ソースから取得したもので、セキュリティ監査は受けていません。

本プロジェクトは「現状のまま」提供され、**明示・黙示を問わずいかなる保証も行いません**。ノードの利用可能性、安全性、安定性、継続的な更新は保証されません。本ページおよび `configs/status.json` の稼働率は、ある時点の単一プローブによる TCP ハンドシェイク結果にすぎず、**ノードが利用可能であることを意味しません**。

**お住まいの法域の法令（越境ネットワークおよびサイバーセキュリティに関する規定を含む）を遵守する場合にのみ**ご利用ください。すべての結果は利用者の責任となります。本プロジェクトは未成年者を対象としていません。

完全な規約——知的財産権および再配布の制限、第三者ソースの表記、セキュリティとプライバシーのリスク開示、責任の制限とその法的境界、通知および削除の手続き——については [`DISCLAIMER.md`](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md) をご覧ください。**本プロジェクトへのアクセス、クローン、購読、使用は、そのすべての規約に同意したものとみなされます。**

問題は [Issues](https://github.com/looomix/Node-Configs/issues) で報告してください。

---

<sub>翻訳は機械生成です。疑義がある場合は英語版が優先されます。</sub>
