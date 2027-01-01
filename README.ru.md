# 🧩 Node-Configs

[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | [Português](README.pt.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | **Русский** | [हिन्दी](README.hi.md) | [🌐 Auto](https://looomix.github.io/Node-Configs/)

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/looomix/Node-Configs/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-10230-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/looomix/Node-Configs?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  Собирает публичные прокси-узлы и преобразует их в готовые к импорту конфигурации <b>Clash / mihomo</b><br>
  Автообновление каждые 12 часов · Последнее обновление <b>2027-01-01 14:26</b><br>
  <sub>Последняя TCP-проверка: доступно 10038/10411 (<b>96%</b>), удалено 177 адресов с отказом</sub>
</p>

> **Перед использованием прочитайте [Отказ от ответственности](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md).**
> Проект только агрегирует данные и преобразует форматы. Он не управляет узлами и не взимает плату, а также **не предоставляет никаких гарантий**;
> публично опубликованные узлы управляются неизвестными третьими лицами, которые могут записывать, изменять или внедрять данные в ваш трафик.
> **Не используйте эти узлы для входа в интернет-банкинг, платёжные системы, госуслуги, корпоративные сети и другие чувствительные системы.**

## Подписка

Вставьте ссылку в поле «Подписка / Удалённая конфигурация» вашего клиента.

| Клиент | Ссылка | Примечания |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) · [Mirror](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) | Узлы + группы прокси + прямые правила для Китая |
| **v2rayN / v2rayNG** | [`AllProtocols.txt`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.txt) · [`base64`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.b64.txt) | Исходные ссылки (также работают с Karing / Hiddify) |
| **Лёгкая** (3110) | [`light.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/light.yaml) | только hy2 / tuic / vless-reality |
| **Низкая задержка** (200) | [`fast.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/fast.yaml) | Самые быстрые узлы по последнему TCP-рукопожатию |

Только узлы, без правил: используйте [`proxies.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/proxies.yaml) как `proxy-provider`.

> Если `raw.githubusercontent.com` выдаёт `EOF` / `connection reset`, используйте зеркальный адрес из таблицы выше.

## Настройки клиента

- Порт `7890`, панель управления `127.0.0.1:9090`. Группы: `🚀 Proxy` (ручной выбор), `♻️ Auto` (глобальный тест скорости выбирает самый быстрый) и региональные группы (например `🇭🇰 HK`, показываются только при достаточном числе узлов).

> В конфигурации есть <b>588</b> узлов с `network: xhttp`, требующих mihomo ≥ 1.19 (Clash Verge Rev 1.7+ / FlClash 0.8+). Старые версии отклонят всю конфигурацию (`unsupported network`); используйте лёгкую версию.

## Выходные файлы

| Путь | Содержимое |
|:---|:---|
| `configs/clash/config.yaml` | Полная конфигурация |
| `configs/clash/{light,fast}.yaml` | Лёгкая / низколатентная версии |
| `configs/clash/proxies.yaml` | Только узлы; можно использовать как `proxy-provider` |
| `configs/clash/split/` | Разбивка по протоколам, ≤300 узлов на файл |
| `configs/protocols/` | Исходные ссылки, сгруппированные по протоколам |
| `configs/status.json` · `configs/index.json` | Результаты проверки · статистика узлов и регионов |

## Механизм обновления

Получить `Files/urls.txt` → извлечь ссылки с помощью `Files/key.json` → разобрать и удалить дубликаты → TCP-проверка → сгенерировать конфигурации по белому списку полей mihomo.

> Узлы WARP MASQUE (`type: masque`) распространяются отдельно через приватный узел и **не** входят в этот репозиторий; здесь они не собираются и не раздаются через GitHub.

Перед каждым коммитом запускаются `pytest`, `check_config.py` и загрузка в реальное ядро mihomo; при сбое любого шага коммит не выполняется. Если число рабочих узлов упало более чем на 40 % по сравнению с прошлым запуском, источники считаются неисправными, и запуск завершается без записи файлов.

## Отказ от ответственности

**Проект только агрегирует публичные данные и преобразует форматы**: он не управляет, не размещает и не предоставляет узлы или сетевые каналы и не взимает плату. Все результаты получены из публичных сторонних источников в Интернете и не проходили аудит безопасности.

Проект предоставляется «как есть», **без каких-либо явных или подразумеваемых гарантий**, и не гарантирует, что узлы будут работоспособны, безопасны, стабильны или постоянно обновляться. Показатель доступности на этой странице и в `configs/status.json` — лишь результат TCP-рукопожатия с одной точки проверки в один момент и **не означает, что узлы работоспособны**.

Используйте только в **соответствии с законами и нормами вашей юрисдикции (включая правила о трансграничных сетях и кибербезопасности)**; вся ответственность лежит на пользователе. Проект не предназначен для несовершеннолетних.

Полные условия — включая интеллектуальную собственность и ограничения на распространение, уведомления о сторонних источниках, раскрытие рисков безопасности и конфиденциальности, ограничение ответственности и его правовые границы, а также порядок уведомления и удаления — см. в [`DISCLAIMER.md`](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md). **Доступ, клонирование, подписка или использование проекта означают принятие всех его условий.**

Сообщайте о проблемах через [Issues](https://github.com/looomix/Node-Configs/issues).

---

<sub>Переводы созданы автоматически; при расхождениях приоритет имеет английская версия.</sub>
