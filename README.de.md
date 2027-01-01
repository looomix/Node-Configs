# 🧩 Node-Configs

[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [Français](README.fr.md) | **Deutsch** | [Español](README.es.md) | [Português](README.pt.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [हिन्दी](README.hi.md) | [🌐 Auto](https://looomix.github.io/Node-Configs/)

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/looomix/Node-Configs/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-10230-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/looomix/Node-Configs?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  Aggregiert öffentliche Proxy-Knoten und wandelt sie in importfertige <b>Clash / mihomo</b>-Konfigurationen um<br>
  Automatische Aktualisierung alle 12 Stunden · Zuletzt aktualisiert <b>2027-01-01 14:26</b><br>
  <sub>Letzter TCP-Test: 10038/10411 erreichbar (<b>96%</b>), 177 abgelehnte Adressen entfernt</sub>
</p>

> **Bitte lies vor der Nutzung den [Haftungsausschluss](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md).**
> Dieses Projekt aggregiert nur Daten und wandelt Formate um. Es betreibt keine Knoten und erhebt keine Gebühren und bietet **keinerlei Gewährleistung**;
> frei veröffentlichte Knoten werden von unbekannten Dritten betrieben, die deinen Datenverkehr protokollieren, verändern oder manipulieren können.
> **Nutze diese Knoten nicht für Online-Banking, Zahlungssysteme, Behördendienste, Firmen-Intranets oder andere sensible Systeme.**

## Abonnement

Füge den Link in deinem Client in das Feld „Abonnement / Remote-Konfiguration“ ein.

| Client | Link | Hinweise |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) · [Mirror](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) | Knoten + Proxy-Gruppen + Direktregeln für China |
| **v2rayN / v2rayNG** | [`AllProtocols.txt`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.txt) · [`base64`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.b64.txt) | Rohe Share-Links (funktioniert auch mit Karing / Hiddify) |
| **Leicht** (3110) | [`light.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/light.yaml) | nur hy2 / tuic / vless-reality |
| **Geringe Latenz** (200) | [`fast.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/fast.yaml) | Schnellste Knoten laut letztem TCP-Handshake |

Nur Knoten, keine Regeln: [`proxies.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/proxies.yaml) als `proxy-provider` verwenden.

> Falls `raw.githubusercontent.com` `EOF` / `connection reset` meldet, nutze die Spiegeladresse aus der Tabelle oben.

## Clienteinstellungen

- Port `7890`, Kontrollpanel `127.0.0.1:9090`. Gruppen: `🚀 Proxy` (manuelle Auswahl), `♻️ Auto` (globaler Geschwindigkeitstest wählt den schnellsten) und Regionsgruppen (z. B. `🇭🇰 HK`, nur bei genügend Knoten sichtbar).

> Die Konfiguration enthält <b>588</b> `network: xhttp`-Knoten, die mihomo ≥ 1.19 (Clash Verge Rev 1.7+ / FlClash 0.8+) erfordern. Ältere Versionen lehnen die gesamte Konfiguration ab (`unsupported network`); nutze stattdessen die leichte Edition.

## Ausgabedateien

| Pfad | Inhalt |
|:---|:---|
| `configs/clash/config.yaml` | Vollständige Konfiguration |
| `configs/clash/{light,fast}.yaml` | Leichte / schnelle Editionen |
| `configs/clash/proxies.yaml` | Nur Knoten; als `proxy-provider` nutzbar |
| `configs/clash/split/` | Nach Protokoll aufgeteilt, ≤300 Knoten pro Datei |
| `configs/protocols/` | Rohe Share-Links nach Protokoll gruppiert |
| `configs/status.json` · `configs/index.json` | Testergebnisse · Knoten- und Regionsstatistik |

## Aktualisierungsmechanismus

`Files/urls.txt` abrufen → Links mit `Files/key.json` extrahieren → parsen und deduplizieren → TCP-Test → Konfigurationen über die mihomo-Feld-Whitelist erzeugen.

> WARP-MASQUE-Knoten (`type: masque`) werden separat über einen privaten Endpunkt verteilt und sind **nicht** Teil dieses Repositorys; hier wird nichts davon abgerufen oder über GitHub bereitgestellt.

Vor jedem Commit laufen `pytest`, `check_config.py` und ein Laden mit einem echten mihomo-Kern; schlägt ein Schritt fehl, wird nichts committet. Sinkt die Zahl funktionierender Knoten um mehr als 40 % gegenüber dem vorherigen Lauf, gelten die Quellen als fehlerhaft und der Lauf bricht ohne Dateischreibvorgänge ab.

## Haftungsausschluss

**Dieses Projekt aggregiert nur öffentliche Daten und konvertiert Formate**: Es betreibt, hostet oder liefert keine Knoten oder Netzwerkkanäle und erhebt keine Gebühren. Alle Ausgaben stammen von öffentlich zugänglichen Drittquellen im Internet und wurden keinem Sicherheitsaudit unterzogen.

Dieses Projekt wird „wie besehen“ bereitgestellt, **ohne jegliche ausdrückliche oder stillschweigende Gewährleistung**, und garantiert nicht, dass Knoten nutzbar, sicher, stabil oder fortlaufend aktualisiert sind. Die Erreichbarkeitsrate auf dieser Seite und in `configs/status.json` ist nur das TCP-Handshake-Ergebnis eines Testpunkts zu einem Zeitpunkt und **bedeutet nicht, dass die Knoten nutzbar sind**.

Nutze es nur **in Übereinstimmung mit den Gesetzen und Vorschriften deiner Jurisdiktion (einschließlich grenzüberschreitender Netzwerk- und Cybersicherheitsregeln)**; alle Folgen trägst du selbst. Das Projekt ist nicht für Minderjährige bestimmt.

Die vollständigen Bedingungen — einschließlich Urheberrecht und Weitergabebeschränkungen, Hinweise zu Drittquellen, Offenlegung von Sicherheits- und Datenschutzrisiken, Haftungsbeschränkung und deren rechtliche Grenzen sowie Melde- und Entfernungsverfahren — stehen in [`DISCLAIMER.md`](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md). **Der Zugriff auf, das Klonen, Abonnieren oder Nutzen dieses Projekts gilt als Zustimmung zu allen Bedingungen.**

Bitte melde Probleme über [Issues](https://github.com/looomix/Node-Configs/issues).

---

<sub>Die Übersetzungen werden automatisch erstellt; maßgeblich ist die englische Fassung.</sub>
