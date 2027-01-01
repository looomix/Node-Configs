# 🧩 Node-Configs

[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | [Português](README.pt.md) | [日本語](README.ja.md) | **한국어** | [Русский](README.ru.md) | [हिन्दी](README.hi.md) | [🌐 Auto](https://looomix.github.io/Node-Configs/)

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/looomix/Node-Configs/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-10230-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/looomix/Node-Configs?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  공개 프록시 노드를 집계하여 바로 가져올 수 있는 <b>Clash / mihomo</b> 설정으로 변환합니다<br>
  12시간마다 자동 업데이트 · 마지막 업데이트 <b>2027-01-01 14:26</b><br>
  <sub>최신 TCP 프로브: 10411개 중 10038개 연결 가능(<b>96%</b>), 거부된 주소 177개 제거</sub>
</p>

> **사용 전에 [면책 조항](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md)을 읽어 주세요.**
> 이 프로젝트는 데이터 집계와 형식 변환만 수행합니다. 어떤 노드도 운영하지 않으며 요금을 받지 않고, **어떤 종류의 보증도 제공하지 않습니다**;
> 공개된 노드는 알 수 없는 제3자가 운영하며, 트래픽을 기록·변조·주입할 수 있습니다.
> **온라인 뱅킹, 결제 시스템, 정부 서비스, 기업 인트라넷 등 민감한 시스템 로그인에 이 노드를 사용하지 마세요.**

## 구독

클라이언트의 "구독 / 원격 설정" 칸에 링크를 붙여넣으세요.

| 클라이언트 | 링크 | 비고 |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) · [Mirror](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) | 노드 + 프록시 그룹 + 중국 직결 규칙 |
| **v2rayN / v2rayNG** | [`AllProtocols.txt`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.txt) · [`base64`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.b64.txt) | 원본 공유 링크 (Karing / Hiddify에서도 동작) |
| **라이트** (3110) | [`light.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/light.yaml) | hy2 / tuic / vless-reality 전용 |
| **저지연** (200) | [`fast.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/fast.yaml) | 최근 TCP 핸드셰이크 기준 가장 빠른 노드 |

노드만, 규칙 없음: [`proxies.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/proxies.yaml)을 `proxy-provider`로 사용하세요.

> `raw.githubusercontent.com`에서 `EOF` / `connection reset`이 발생하면 위 표의 미러 주소를 사용하세요.

## 클라이언트 설정

- 포트 `7890`, 제어판 `127.0.0.1:9090`. 그룹: `🚀 Proxy`(수동 선택), `♻️ Auto`(전체 속도 테스트로 가장 빠른 노드 자동 선택), 지역 그룹(예: `🇭🇰 HK`, 노드가 충분할 때만 표시).

> 설정에는 <b>588</b>개의 `network: xhttp` 노드가 있으며 mihomo ≥ 1.19(Clash Verge Rev 1.7+ / FlClash 0.8+)가 필요합니다. 구버전은 `unsupported network` 오류로 전체 설정을 거부하므로 라이트 버전을 사용하세요.

## 출력 파일

| 경로 | 내용 |
|:---|:---|
| `configs/clash/config.yaml` | 전체 설정 |
| `configs/clash/{light,fast}.yaml` | 라이트 / 저지연 버전 |
| `configs/clash/proxies.yaml` | 노드만; `proxy-provider`로 사용 가능 |
| `configs/clash/split/` | 프로토콜별 분할, 파일당 ≤300 노드 |
| `configs/protocols/` | 프로토콜별 원본 공유 링크 |
| `configs/status.json` · `configs/index.json` | 프로브 결과 · 노드 및 지역 통계 |

## 업데이트 방식

`Files/urls.txt` 가져오기 → `Files/key.json`으로 링크 추출 → 파싱 및 중복 제거 → TCP 프로브 → mihomo 필드 화이트리스트로 설정 생성.

> WARP MASQUE(`type: masque`) 노드는 비공개 엔드포인트를 통해 별도로 배포되며 이 저장소에 **포함되지 않습니다**. 여기서는 GitHub에서 가져오거나 제공하지 않습니다.

커밋 전마다 `pytest`, `check_config.py`, 실제 mihomo 코어 로드 검사가 실행되며 어느 단계든 실패하면 커밋되지 않습니다. 작동 노드 수가 이전 실행보다 40% 이상 감소하면 업스트림 소스에 문제가 있다고 판단하여 파일을 쓰지 않고 실행이 실패합니다.

## 면책 조항

**이 프로젝트는 공개 데이터를 집계하고 형식을 변환할 뿐입니다**: 어떤 노드나 네트워크 경로도 운영·호스팅·제공하지 않으며 요금을 받지 않습니다. 모든 출력은 인터넷의 공개 제3자 소스에서 수집되었으며 보안 감사를 받지 않았습니다.

이 프로젝트는 "있는 그대로" 제공되며, **명시적이든 묵시적이든 어떠한 보증도 하지 않으며**, 노드의 사용 가능성·안전성·안정성·지속적 업데이트를 보장하지 않습니다. 이 페이지와 `configs/status.json`의 가용률은 특정 시점 단일 프로브의 TCP 핸드셰이크 결과일 뿐이며 **노드가 사용 가능함을 의미하지 않습니다**.

**거주 지역의 법률 및 규정(국경 간 네트워크 및 사이버 보안 관련 규정 포함)을 준수하는 경우에만** 사용하세요. 모든 결과의 책임은 사용자에게 있습니다. 이 프로젝트는 미성년자를 대상으로 하지 않습니다.

전체 약관——지식재산권 및 재배포 제한, 제3자 소스 고지, 보안 및 개인정보 위험 공개, 책임 제한 및 그 법적 경계, 통지 및 삭제 절차——은 [`DISCLAIMER.md`](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md)를 참고하세요. **이 프로젝트에 접속, 복제, 구독 또는 사용하는 것은 모든 약관에 동의하는 것으로 간주됩니다.**

문제는 [Issues](https://github.com/looomix/Node-Configs/issues)로 신고해 주세요.

---

<sub>번역은 기계 생성이며, 해석상 차이가 있으면 영어 버전이 우선합니다.</sub>
