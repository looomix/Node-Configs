# 🧩 Node-Configs

[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | **Français** | [Deutsch](README.de.md) | [Español](README.es.md) | [Português](README.pt.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [हिन्दी](README.hi.md) | [🌐 Auto](https://looomix.github.io/Node-Configs/)

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/looomix/Node-Configs/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-10230-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/looomix/Node-Configs?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  Agrège des nœuds proxy publics et les convertit en configurations <b>Clash / mihomo</b> prêtes à importer<br>
  Mis à jour automatiquement toutes les 12 heures · Dernière mise à jour <b>2027-01-01 14:26</b><br>
  <sub>Dernier test TCP : 10038/10411 joignables (<b>96%</b>), 177 adresses refusées supprimées</sub>
</p>

> **Veuillez lire l'[Avertissement](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md) avant utilisation.**
> Ce projet ne fait qu'agréger des données et convertir des formats. Il n'exploite aucun nœud et ne facture aucun frais, et il n'offre **aucune garantie** ;
> les nœuds librement publiés sont exploités par des tiers inconnus, qui peuvent enregistrer, altérer ou injecter dans votre trafic.
> **N'utilisez pas ces nœuds pour vous connecter à des services bancaires, de paiement, publics, à des intranets d'entreprise ou à tout autre système sensible.**

## Abonnement

Collez le lien dans le champ « Abonnement / Configuration distante » de votre client.

| Client | Lien | Remarques |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) · [Mirror](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) | Nœuds + groupes de proxy + règles directes pour la Chine |
| **v2rayN / v2rayNG** | [`AllProtocols.txt`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.txt) · [`base64`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.b64.txt) | Liens de partage bruts (fonctionne aussi avec Karing / Hiddify) |
| **Léger** (3110) | [`light.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/light.yaml) | hy2 / tuic / vless-reality uniquement |
| **Faible latence** (200) | [`fast.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/fast.yaml) | Nœuds les plus rapides selon le dernier handshake TCP |

Nœuds uniquement, sans règles : utilisez [`proxies.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/proxies.yaml) comme `proxy-provider`.

> Si `raw.githubusercontent.com` renvoie `EOF` / `connection reset`, utilisez l'adresse miroir du tableau ci-dessus.

## Réglages du client

- Port `7890`, panneau de contrôle `127.0.0.1:9090`. Groupes : `🚀 Proxy` (sélection manuelle), `♻️ Auto` (test global choisit le plus rapide) et groupes régionaux (ex. `🇭🇰 HK`, affichés seulement si la région a assez de nœuds).

> La configuration contient <b>588</b> nœuds `network: xhttp`, nécessitant mihomo ≥ 1.19 (Clash Verge Rev 1.7+ / FlClash 0.8+). Les versions antérieures rejetteront toute la configuration (`unsupported network`) ; utilisez l'édition légère.

## Fichiers générés

| Chemin | Contenu |
|:---|:---|
| `configs/clash/config.yaml` | Configuration complète |
| `configs/clash/{light,fast}.yaml` | Éditions légère / faible latence |
| `configs/clash/proxies.yaml` | Nœuds uniquement ; utilisable comme `proxy-provider` |
| `configs/clash/split/` | Découpage par protocole, ≤300 nœuds par fichier |
| `configs/protocols/` | Liens de partage bruts groupés par protocole |
| `configs/status.json` · `configs/index.json` | Résultats du test · statistiques de nœuds et de régions |

## Mécanisme de mise à jour

Récupérer `Files/urls.txt` → extraire les liens avec `Files/key.json` → analyser et dédupliquer → test TCP → générer les configurations via la liste blanche de champs mihomo.

> Les nœuds WARP MASQUE (`type: masque`) sont distribués séparément via un point d'accès privé et ne font **pas** partie de ce dépôt ; rien ici n'est récupéré ou servi depuis GitHub.

Avant chaque commit, `pytest`, `check_config.py` et un chargement par un vrai cœur mihomo sont exécutés ; en cas d'échec, rien n'est commité. Si le nombre de nœuds fonctionnels chute de plus de 40 % par rapport à l'exécution précédente, les sources amont sont jugées défaillantes et l'exécution échoue sans écrire de fichiers.

## Avertissement

**Ce projet ne fait qu'agréger des données publiques et convertir des formats** : il n'exploite, n'héberge ni ne fournit aucun nœud ou canal réseau, et ne facture aucun frais. Toute sortie provient de sources tierces publiques sur Internet et n'a fait l'objet d'aucun audit de sécurité.

Ce projet est fourni « en l'état », **sans garantie expresse ou implicite**, et ne garantit pas que les nœuds soient utilisables, sûrs, stables ou mis à jour. Le taux de disponibilité affiché ici et dans `configs/status.json` ne reflète qu'un handshake TCP d'un point de sonde à un instant donné et **ne signifie pas que les nœuds sont utilisables**.

Utilisez-le uniquement en **conformité avec les lois et règlements de votre juridiction (y compris en matière de mise en réseau transfrontalière et de cybersécurité)** ; vous assumez toutes les conséquences. Ce projet ne s'adresse pas aux mineurs.

Pour l'intégralité des conditions — propriété intellectuelle et restrictions de redistribution, mentions des sources tierces, risques de sécurité et de confidentialité, limitation de responsabilité et ses limites légales, procédure de notification et retrait — voir [`DISCLAIMER.md`](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md). **Accéder à ce projet, le cloner, s'y abonner ou l'utiliser vaut acceptation de l'ensemble de ses conditions.**

Veuillez signaler les problèmes via [Issues](https://github.com/looomix/Node-Configs/issues).

---

<sub>Les traductions sont générées automatiquement ; la version anglaise fait foi.</sub>
