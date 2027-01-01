# 🧩 Node-Configs

[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | **Português** | [日本語](README.ja.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [हिन्दी](README.hi.md) | [🌐 Auto](https://looomix.github.io/Node-Configs/)

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/looomix/Node-Configs/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-10230-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/looomix/Node-Configs?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  Agrega nós proxy públicos e os converte em configurações <b>Clash / mihomo</b> prontas para importar<br>
  Atualizado automaticamente a cada 12 horas · Última atualização <b>2027-01-01 14:26</b><br>
  <sub>Último teste TCP: 10038/10411 alcançáveis (<b>96%</b>), 177 endereços recusados removidos</sub>
</p>

> **Leia a [Isenção de responsabilidade](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md) antes de usar.**
> Este projeto apenas agrega dados e converte formatos. Não opera nós nem cobra taxas, e não oferece **garantia de qualquer tipo**;
> nós publicados livremente são operados por terceiros desconhecidos, que podem registrar, alterar ou injetar no seu tráfego.
> **Não use estes nós para acessar bancos on-line, sistemas de pagamento, serviços governamentais, intranets corporativas ou qualquer outro sistema sensível.**

## Assinatura

Cole o link no campo “Assinatura / Configuração remota” do seu cliente.

| Cliente | Link | Observações |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) · [Mirror](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) | Nós + grupos de proxy + regras diretas para a China |
| **v2rayN / v2rayNG** | [`AllProtocols.txt`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.txt) · [`base64`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.b64.txt) | Links de compartilhamento brutos (também funciona com Karing / Hiddify) |
| **Leve** (3110) | [`light.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/light.yaml) | apenas hy2 / tuic / vless-reality |
| **Baixa latência** (200) | [`fast.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/fast.yaml) | Nós mais rápidos segundo o último handshake TCP |

Apenas nós, sem regras: use [`proxies.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/proxies.yaml) como `proxy-provider`.

> Se `raw.githubusercontent.com` retornar `EOF` / `connection reset`, use o endereço espelho da tabela acima.

## Configurações do cliente

- Porta `7890`, painel de controle `127.0.0.1:9090`. Grupos: `🚀 Proxy` (seleção manual), `♻️ Auto` (teste global escolhe o mais rápido) e grupos regionais (ex. `🇭🇰 HK`, exibidos só se a região tiver nós suficientes).

> A configuração contém <b>588</b> nós `network: xhttp`, que exigem mihomo ≥ 1.19 (Clash Verge Rev 1.7+ / FlClash 0.8+). Versões antigas rejeitarão toda a configuração (`unsupported network`); use a edição leve.

## Arquivos gerados

| Caminho | Conteúdo |
|:---|:---|
| `configs/clash/config.yaml` | Configuração completa |
| `configs/clash/{light,fast}.yaml` | Edições leve / baixa latência |
| `configs/clash/proxies.yaml` | Apenas nós; utilizável como `proxy-provider` |
| `configs/clash/split/` | Dividido por protocolo, ≤300 nós por arquivo |
| `configs/protocols/` | Links de compartilhamento agrupados por protocolo |
| `configs/status.json` · `configs/index.json` | Resultados do teste · estatísticas de nós e regiões |

## Mecanismo de atualização

Baixar `Files/urls.txt` → extrair links com `Files/key.json` → analisar e deduplicar → teste TCP → gerar configurações usando a lista branca de campos do mihomo.

> Os nós WARP MASQUE (`type: masque`) são distribuídos separadamente por um endpoint privado e **não** fazem parte deste repositório; nada aqui é baixado ou servido pelo GitHub.

Antes de cada commit são executados `pytest`, `check_config.py` e uma carga com um núcleo mihomo real; se alguma etapa falhar, nada é confirmado. Se o número de nós funcionais cair mais de 40% em relação à execução anterior, as fontes são consideradas defeituosas e a execução falha sem gravar arquivos.

## Isenção de responsabilidade

**Este projeto apenas agrega dados públicos e converte formatos**: não opera, hospeda nem fornece nós ou canais de rede, e não cobra taxas. Toda saída é obtida de fontes públicas de terceiros na Internet e não passou por auditoria de segurança.

Este projeto é fornecido “como está”, **sem garantia expressa ou implícita de qualquer tipo**, e não garante que os nós sejam utilizáveis, seguros, estáveis ou continuamente atualizados. A taxa de disponibilidade nesta página e em `configs/status.json` é apenas o resultado do handshake TCP de um ponto de sondagem em um instante e **não significa que os nós sejam utilizáveis**.

Use somente em **conformidade com as leis e regulamentos da sua jurisdição (incluindo os relativos a redes transfronteiriças e segurança cibernética)**; você assume todas as consequências. Este projeto não se destina a menores.

Para os termos completos — propriedade intelectual e restrições de redistribuição, avisos de fontes de terceiros, riscos de segurança e privacidade, limitação de responsabilidade e seus limites legais, e procedimentos de notificação e remoção — consulte [`DISCLAIMER.md`](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md). **Acessar, clonar, assinar ou usar este projeto implica aceitar todos os seus termos.**

Relate problemas via [Issues](https://github.com/looomix/Node-Configs/issues).

---

<sub>As traduções são geradas automaticamente; a versão em inglês prevalece.</sub>
