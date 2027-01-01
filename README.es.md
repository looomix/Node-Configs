# 🧩 Node-Configs

[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | **Español** | [Português](README.pt.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [हिन्दी](README.hi.md) | [🌐 Auto](https://looomix.github.io/Node-Configs/)

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/looomix/Node-Configs/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-10230-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/looomix/Node-Configs?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  Agrega nodos proxy públicos y los convierte en configuraciones <b>Clash / mihomo</b> listas para importar<br>
  Actualización automática cada 12 horas · Última actualización <b>2027-01-01 14:26</b><br>
  <sub>Última prueba TCP: 10038/10411 accesibles (<b>96%</b>), 177 direcciones rechazadas eliminadas</sub>
</p>

> **Lee el [Descargo de responsabilidad](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md) antes de usar.**
> Este proyecto solo agrega datos y convierte formatos. No opera ningún nodo ni cobra tarifas, y no ofrece **ninguna garantía**;
> los nodos publicados libremente son operados por terceros desconocidos, que pueden registrar, alterar o inyectar en tu tráfico.
> **No uses estos nodos para acceder a banca en línea, sistemas de pago, servicios gubernamentales, intranets corporativas ni cualquier otro sistema sensible.**

## Suscripción

Pega el enlace en el campo «Suscripción / Configuración remota» de tu cliente.

| Cliente | Enlace | Notas |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) · [Mirror](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) | Nodos + grupos de proxy + reglas directas para China |
| **v2rayN / v2rayNG** | [`AllProtocols.txt`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.txt) · [`base64`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.b64.txt) | Enlaces de compartición sin procesar (también funciona con Karing / Hiddify) |
| **Ligera** (3110) | [`light.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/light.yaml) | solo hy2 / tuic / vless-reality |
| **Baja latencia** (200) | [`fast.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/fast.yaml) | Nodos más rápidos según el último handshake TCP |

Solo nodos, sin reglas: usa [`proxies.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/proxies.yaml) como `proxy-provider`.

> Si `raw.githubusercontent.com` muestra `EOF` / `connection reset`, usa la dirección espejo de la tabla anterior.

## Ajustes del cliente

- Puerto `7890`, panel de control `127.0.0.1:9090`. Grupos: `🚀 Proxy` (selección manual), `♻️ Auto` (prueba global elige el más rápido) y grupos por región (p. ej. `🇭🇰 HK`, solo si la región tiene suficientes nodos).

> La configuración contiene <b>588</b> nodos `network: xhttp`, que requieren mihomo ≥ 1.19 (Clash Verge Rev 1.7+ / FlClash 0.8+). Las versiones antiguas rechazarán toda la configuración (`unsupported network`); usa la edición ligera.

## Archivos generados

| Ruta | Contenido |
|:---|:---|
| `configs/clash/config.yaml` | Configuración completa |
| `configs/clash/{light,fast}.yaml` | Ediciones ligera / baja latencia |
| `configs/clash/proxies.yaml` | Solo nodos; utilizable como `proxy-provider` |
| `configs/clash/split/` | División por protocolo, ≤300 nodos por archivo |
| `configs/protocols/` | Enlaces de compartición agrupados por protocolo |
| `configs/status.json` · `configs/index.json` | Resultados de la prueba · estadísticas de nodos y regiones |

## Mecanismo de actualización

Descargar `Files/urls.txt` → extraer enlaces con `Files/key.json` → analizar y deduplicar → prueba TCP → generar configuraciones con la lista blanca de campos de mihomo.

> Los nodos WARP MASQUE (`type: masque`) se distribuyen por separado mediante un punto de acceso privado y **no** forman parte de este repositorio; aquí no se descarga ni sirve nada desde GitHub.

Antes de cada commit se ejecutan `pytest`, `check_config.py` y una carga con un núcleo mihomo real; si falla algún paso no se confirma nada. Si el número de nodos funcionales cae más de un 40 % respecto a la ejecución anterior, las fuentes se consideran defectuosas y la ejecución falla sin escribir archivos.

## Descargo de responsabilidad

**Este proyecto solo agrega datos públicos y convierte formatos**: no opera, aloja ni proporciona ningún nodo o canal de red, ni cobra tarifas. Todo el resultado se obtiene de fuentes públicas de terceros en Internet y no ha sido sometido a ninguna auditoría de seguridad.

Este proyecto se ofrece «tal cual», **sin garantía expresa o implícita de ningún tipo**, y no garantiza que los nodos sean utilizables, seguros, estables ni actualizados continuamente. La tasa de disponibilidad de esta página y de `configs/status.json` es solo el resultado del handshake TCP de un punto de sondeo en un momento dado y **no significa que los nodos sean utilizables**.

Úsalo únicamente en **cumplimiento de las leyes y regulaciones de tu jurisdicción (incluidas las relativas a redes transfronterizas y ciberseguridad)**; asumes todas las consecuencias. Este proyecto no está destinado a menores.

Para los términos completos —propiedad intelectual y restricciones de redistribución, avisos de fuentes de terceros, riesgos de seguridad y privacidad, limitación de responsabilidad y sus límites legales, y procedimientos de notificación y retirada— consulta [`DISCLAIMER.md`](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md). **Acceder, clonar, suscribirse o usar este proyecto implica aceptar todos sus términos.**

Informa de problemas mediante [Issues](https://github.com/looomix/Node-Configs/issues).

---

<sub>Las traducciones se generan automáticamente; prevalece la versión en inglés.</sub>
