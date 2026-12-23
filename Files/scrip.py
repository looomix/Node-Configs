"""Node-Configs main pipeline.

Fetch public subscription sources listed in urls.txt -> extract share links -> parse
into unified nodes -> TCP health probe -> filter by the client whitelist -> generate
Clash configs -> write README and statistics.

Usage:
    python Files/scrip.py                 # CI default: full generation
    python Files/scrip.py --skip-health   # Local debugging: skip network probing, much faster
"""

import argparse
import asyncio
import base64
import json
import logging
import os
import re
import shutil
from datetime import datetime

import aiohttp
import pytz
import yaml
from bs4 import BeautifulSoup

import health
from converters import (SCHEME_TO_CATEGORY, clash_proxy, is_valid_ss,
                        masque_key_ok, masque_node_to_uri, parse_masque_proxy,
                        parse_uri, sanitize_clash_proxy)
from yaml_utils import dump_yaml

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, '..'))

URLS_FILE = os.path.join(SCRIPT_DIR, 'urls.txt')
KEYWORDS_FILE = os.path.join(SCRIPT_DIR, 'key.json')
# WARP MASQUE lives in its own top-level folder (sources + node pool + generated outputs),
# kept completely separate from the main subscription under configs/.
MASQUE_DIR = os.path.join(PROJECT_ROOT, 'warp-masque')
MASQUE_FILE = os.path.join(MASQUE_DIR, 'pool.yaml')
PROTOCOL_DIR = os.path.join(PROJECT_ROOT, 'configs/protocols')
CLASH_DIR = os.path.join(PROJECT_ROOT, 'configs/clash')
SPLIT_DIR = os.path.join(CLASH_DIR, 'split')
STATUS_FILE = os.path.join(PROJECT_ROOT, 'configs/status.json')
INDEX_FILE = os.path.join(PROJECT_ROOT, 'configs/index.json')
README_FILE = os.path.join(PROJECT_ROOT, 'README.md')
STATS_FILE = os.path.join(PROJECT_ROOT, 'stats.json')

REQUEST_TIMEOUT = 20
CONCURRENT_REQUESTS = 10
FETCH_RETRIES = 3
MAX_CONFIG_LENGTH = 1500
MIN_PERCENT25_COUNT = 15

# Splitting: too many nodes in a single file noticeably slows parsing on mobile clients,
# so split each protocol into chunks of at most N nodes.
SPLIT_CHUNK = int(os.environ.get('SPLIT_CHUNK', '300'))

# Circuit breaker: if the usable node count falls below 60% of the previous run and
# the previous run had more than 300 nodes, treat it as an upstream failure and abort.
MIN_NODE_RATIO = float(os.environ.get('MIN_NODE_RATIO', '0.6'))
MIN_NODE_FLOOR = int(os.environ.get('MIN_NODE_FLOOR', '300'))

# Low-latency subset: only nodes whose TCP handshake took under 800ms, sorted, top N.
FAST_COUNT = int(os.environ.get('FAST_COUNT', '200'))
FAST_MAX_MS = int(os.environ.get('FAST_MAX_MS', '800'))
# Latency buckets used for sorting: nodes in the same bucket sort by name, so a few
# milliseconds of jitter does not reshuffle the whole file on every run.
FAST_BUCKET_MS = 100

# Region groups: create an automatic selection group for each of the most populated
# regions, making it easy to pick routes by region manually.
REGION_MIN_NODES = int(os.environ.get('REGION_MIN_NODES', '40'))
REGION_MAX_GROUPS = int(os.environ.get('REGION_MAX_GROUPS', '6'))

GITHUB_REPO_PATH = os.environ.get('REPO_SLUG', 'looomix/Node-Configs')
GITHUB_BRANCH = os.environ.get('REPO_BRANCH', 'main')

USER_AGENT = f'Mozilla/5.0 (compatible; Node-Configs/2.1; +https://github.com/{GITHUB_REPO_PATH})'

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(levelname)s - %(message)s')

# WireGuard is not listed: share links have no unified wireguard:// syntax, so the
# keys and peer information cannot be reliably reconstructed; anything scraped would
# fail conversion 100% of the time, so it is not collected at all.
PROTOCOL_CATEGORIES = [
    "Vmess", "Vless", "Trojan", "ShadowSocks", "ShadowSocksR",
    "Tuic", "Hysteria2",
]

# Used to tell whether a block of text is really subscription content.
PROTOCOL_MARKERS = (
    'vmess://', 'vless://', 'trojan://', 'ss://', 'ssr://',
    'shadowsocks://', 'tuic://', 'tuic5://', 'hy2://', 'hysteria2://',
)

SCHEME_BOUNDARY = re.compile(
    r'(?=(?:vmess|vless|trojan|ssr|ss|shadowsocks|hysteria2|hy2|tuic5|tuic)://)',
    re.IGNORECASE,
)

# Scheme names sorted from longest to shortest, used to tell whether an `xx://` is
# actually the tail of a longer scheme.
SCHEME_NAMES = ('shadowsocks', 'hysteria2', 'trojan', 'vless', 'vmess',
                'tuic5', 'tuic', 'ssr', 'hy2', 'ss')

UUID_PATTERN = re.compile(
    r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-'
    r'[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
)

FLAG_PATTERN = re.compile(r'[\U0001F1E6-\U0001F1FF]{2}')
REGIONAL_BASE = 0x1F1E6

TYPE_LABELS = {
    'vmess': 'Vmess',
    'vless': 'Vless',
    'trojan': 'Trojan',
    'ss': 'SS',
    'ssr': 'SSR',
    'hysteria2': 'Hy2',
    'tuic': 'Tuic',
    'masque': 'Masque',
}

# Protocols kept in the mobile light edition: hysteria2 / tuic use QUIC and have the
# highest handshake success rate on weak networks; for vless only REALITY is kept
# (no self-signed certificate needed, lowest chance of interference by middleboxes).
LIGHT_TYPES = frozenset({'hysteria2', 'tuic'})


# --------------------------------------------------------------------------
# Fetching and text normalization
# --------------------------------------------------------------------------

def decode_base64_subscription(text):
    """Decode a whole base64 subscription response to plain text, or return None."""
    if not isinstance(text, str) or not text.strip():
        return None
    # The base64 alphabet has no `:`, so anything containing `://` is already plain text.
    if '://' in text:
        return None

    compact = re.sub(r'\s+', '', text)
    if len(compact) < 16:
        return None

    normalized = compact.replace('-', '+').replace('_', '/')
    normalized += '=' * (-len(normalized) % 4)
    try:
        decoded = base64.b64decode(normalized, validate=False).decode('utf-8')
    except (ValueError, UnicodeDecodeError):
        return None

    # The decoded result must actually contain node links, so ordinary text is not
    # mistaken for base64.
    if not any(marker in decoded.lower() for marker in PROTOCOL_MARKERS):
        return None

    printable = sum(1 for ch in decoded if ch.isprintable() or ch in '\r\n\t')
    if printable / max(len(decoded), 1) < 0.95:
        return None
    return decoded


def extract_text_from_html(html):
    soup = BeautifulSoup(html, 'html.parser')
    for tag in soup(['script', 'style', 'noscript']):
        tag.decompose()
    # stripped_strings yields text line by line, avoiding duplicates from nested tags.
    parts = list(soup.stripped_strings)
    # Some sources only put links in href / textarea, invisible in the body text,
    # so pull those out separately.
    for tag in soup.find_all(['a', 'textarea', 'input']):
        for attr in ('href', 'value'):
            value = tag.get(attr)
            if value and '://' in value:
                parts.append(value)
    return '\n'.join(parts)


def normalize_body(body, content_type):
    """Convert a response body into plain text to match against, handling HTML and base64."""
    text = body.decode('utf-8', 'ignore')
    looks_like_html = 'html' in (content_type or '').lower() and '<' in text

    if looks_like_html:
        plain_text = extract_text_from_html(text)
        decoded = decode_base64_subscription(text)
        # If the page is wrapped in base64, the decoded result contains more nodes.
        if decoded and decoded.count('://') > plain_text.count('://'):
            return decoded
        return plain_text

    decoded = decode_base64_subscription(text)
    return decoded or text


def load_urls(path):
    """Read the source list: ignore blank lines and `#` comments, deduplicate, keep order."""
    urls, seen = [], set()
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            url = line.split('#', 1)[0].strip()
            if not url or url in seen:
                continue
            seen.add(url)
            urls.append(url)
    return urls


async def fetch_url(session, url):
    for attempt in range(1, FETCH_RETRIES + 1):
        try:
            async with session.get(url, timeout=REQUEST_TIMEOUT) as response:
                response.raise_for_status()
                body = await response.read()
                text = normalize_body(body, response.headers.get('Content-Type', ''))
                logging.info(f"Successfully fetched: {url} "
                             f"(attempt {attempt}/{FETCH_RETRIES}, {len(body)} bytes)")
                return url, text
        except Exception as e:
            if attempt < FETCH_RETRIES:
                logging.warning(f"Failed to fetch {url} "
                                f"(attempt {attempt}/{FETCH_RETRIES}): {e}. Retrying...")
                await asyncio.sleep(attempt)
            else:
                logging.error(f"Failed to fetch {url} after {FETCH_RETRIES} attempts: {e}")
    return url, None


# --------------------------------------------------------------------------
# Link extraction and cleaning
# --------------------------------------------------------------------------

def filter_reason(config):
    """Return the reason a link is filtered out; None means keep it."""
    if 'i_love_' in config.lower():
        return 'i_love_'
    if config.count('%25') >= MIN_PERCENT25_COUNT:
        return 'percent25'
    if len(config) >= MAX_CONFIG_LENGTH:
        return 'too_long'
    if '%2525' in config:
        return 'double_encoded'
    return None


def is_mislabeled_ss(config):
    """Some sources mislabel Vless nodes as ss://; detect them here.

    Valid Shadowsocks credentials must decode to "known-cipher:password" and can
    never be a bare UUID; therefore "cannot decode SS credentials + credentials are
    a UUID + vless parameters present" is almost certainly a mislabel.
    """
    if str(config)[:5].lower() != 'ss://':
        return False
    if is_valid_ss(config):
        return False

    body = config[len('ss://'):]
    if '@' not in body:
        return False
    userinfo = re.split(r'@', body, maxsplit=1)[0]
    if not UUID_PATTERN.match(userinfo):
        return False

    lowered = config.lower()
    return ('security=' in lowered or 'encryption=' in lowered
            or 'pbk=' in lowered or 'flow=' in lowered)


def is_scheme_tail(config, position, token):
    """Tell whether the `token://` at position is the tail of a longer scheme (`ss://` in `vless://`)."""
    for name in SCHEME_NAMES:
        if name == token or not name.endswith(token):
            continue
        start = position - (len(name) - len(token))
        if start < 0:
            continue
        if (config[start:position + len(token)].lower() == name
                and config[position + len(token):position + len(token) + 3] == '://'):
            return True
    return False


def split_glued_links(config):
    """Sources sometimes glue two links together; split them at scheme boundaries.

    Note that `vless://` / `vmess://` contain `ss://` starting at the 4th character;
    using the zero-width lookahead directly as a separator would split `vless://a`
    into `vle` + `ss://a` and destroy both nodes. So every candidate position is
    checked first to confirm it is not the tail of a longer scheme.
    """
    if config.count('://') < 2:
        return [config]

    starts = []
    for match in SCHEME_BOUNDARY.finditer(config):
        position = match.start()
        token = config[position:].split('://', 1)[0].lower()
        if is_scheme_tail(config, position, token):
            continue
        starts.append(position)

    if not starts:
        return [config]
    pieces = [config[start:end]
              for start, end in zip(starts, starts[1:] + [len(config)])]
    return [piece for piece in pieces if piece] or [config]


def category_of(config):
    """Determine which protocol category a link belongs to from its scheme."""
    if '://' not in config:
        return None
    return SCHEME_TO_CATEGORY.get(config.split('://', 1)[0].lower())


def find_matches(text, protocol_patterns):
    """Extract nodes with the per-protocol regexes and count filtered entries."""
    matches = {}
    stats = {'i_love_': 0, 'percent25': 0, 'too_long': 0,
             'double_encoded': 0, 'reclassified': 0}

    compiled = {}
    for category, patterns in protocol_patterns.items():
        for pattern_str in patterns:
            if not isinstance(pattern_str, str):
                continue
            try:
                compiled.setdefault(category, []).append(
                    re.compile(pattern_str, re.IGNORECASE | re.MULTILINE))
            except re.error as e:
                logging.error(f"Regex error for '{pattern_str}' in '{category}': {e}")

    for category, patterns in compiled.items():
        found = set()
        for pattern in patterns:
            for raw_item in pattern.findall(text):
                for item in split_glued_links(raw_item.strip()):
                    item = item.strip()
                    # After splitting glued links, each link must belong to the
                    # category matching its own scheme.
                    if not item or category_of(item) != category:
                        continue
                    reason = filter_reason(item)
                    if reason:
                        stats[reason] += 1
                        continue
                    found.add(item)
        if found:
            matches[category] = found

    # Move Vless nodes mislabeled by sources as ss:// to their proper category,
    # avoiding unusable generated links.
    ss_configs = matches.get('ShadowSocks')
    if ss_configs:
        mislabeled = {c for c in ss_configs if is_mislabeled_ss(c)}
        if mislabeled:
            rest = ss_configs - mislabeled
            if rest:
                matches['ShadowSocks'] = rest
            else:
                del matches['ShadowSocks']
            matches.setdefault('Vless', set()).update(
                'vless://' + c[len('ss://'):] for c in mislabeled
            )
            stats['reclassified'] += len(mislabeled)

    return matches, stats


# --------------------------------------------------------------------------
# Node organization
# --------------------------------------------------------------------------

def collect_nodes(final_configs):
    """Parse each protocol's links into unified nodes.

    Returns (nodes, skipped_by_protocol, valid_links):
      nodes       deduplicated nodes (same name and parameters kept only once);
      skipped     number of unparseable entries per protocol;
      valid_links set of raw links that parse successfully -- protocol files
                  only output these, so fragments are not written into
                  AllProtocols.txt and rejected by clients on import.
    """
    nodes = []
    skipped = {}
    valid_links = set()
    seen = set()

    for category in PROTOCOL_CATEGORIES:
        for uri in sorted(final_configs.get(category, ())):
            node = parse_uri(uri)
            if node is None:
                skipped[category] = skipped.get(category, 0) + 1
                continue
            valid_links.add(uri)

            identity = tuple(sorted(
                (key, str(value)) for key, value in node.items() if key != 'name'
            ))
            if identity in seen:
                continue
            seen.add(identity)
            nodes.append(node)

    return nodes, skipped, valid_links


def load_masque_nodes(path=None):
    """Load the static WARP MASQUE pool (mihomo proxy mappings) into unified nodes.

    MASQUE has no share-link pool to scrape: nodes carry an EC private key and
    are usually published as mihomo YAML. They are therefore read from
    warp-masque/pool.yaml and deduplicated by endpoint + credential + SNI/URI,
    so the same account scraped from several exports collapses into one node.
    """
    path = path or MASQUE_FILE
    if not os.path.exists(path):
        return []
    try:
        with open(path, 'r', encoding='utf-8') as f:
            doc = yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError) as e:
        logging.error(f"Failed to load {path}: {e}")
        return []

    raw = doc.get('proxies') if isinstance(doc, dict) else doc
    if not isinstance(raw, list):
        return []

    nodes, seen = [], set()
    for item in raw:
        if not isinstance(item, dict) or item.get('type') != 'masque':
            continue
        node = parse_masque_proxy(item)
        if not node:
            continue
        if not masque_key_ok(node['private_key']) or not masque_key_ok(node['public_key']):
            continue
        identity = (node['server'], node['port'], node['private_key'],
                    node.get('sni', ''), node.get('uri', ''))
        if identity in seen:
            continue
        seen.add(identity)
        nodes.append(node)
    return nodes


def write_masque_outputs():
    """Generate the standalone WARP MASQUE folder (warp-masque/); return the node count.

    Everything masque-related stays out of configs/: its own full config, provider
    file, splits, `masque://` links and index are written next to the source pool.
    """
    masque_nodes = load_masque_nodes()
    if not masque_nodes:
        return 0

    assign_unique_names(masque_nodes)
    region_map = {node['name']: node['region'] for node in masque_nodes}
    masque_proxies = build_clash_proxies(masque_nodes)
    if not masque_proxies:
        return 0

    os.makedirs(MASQUE_DIR, exist_ok=True)
    write_clash_document(
        masque_proxies, os.path.join(MASQUE_DIR, 'config.yaml'),
        'Auto-generated by Node-Configs (WARP MASQUE pool: separate subscription, requires mihomo >= 1.19.20)',
        region_map)
    dump_yaml({'proxies': masque_proxies}, os.path.join(MASQUE_DIR, 'proxies.yaml'),
              header='# Auto-generated by Node-Configs (WARP MASQUE pool). Usable as a proxy-provider.\n')
    masque_splits = write_clash_splits(masque_proxies,
                                       directory=os.path.join(MASQUE_DIR, 'split'))
    masque_links = {masque_node_to_uri(node) for node in masque_nodes}
    write_protocol_file(MASQUE_DIR, 'Masque', masque_links)
    write_json(os.path.join(MASQUE_DIR, 'index.json'), {
        'updated_at': datetime.now(pytz.timezone('Asia/Shanghai')).strftime('%Y-%m-%d %H:%M:%S'),
        'nodes': len(masque_proxies),
        'splits': len(masque_splits),
        'pool': 'pool.yaml',
    })
    logging.info(f"WARP MASQUE: {len(masque_proxies)} nodes written to "
                 f"{os.path.relpath(MASQUE_DIR, PROJECT_ROOT)}/")
    return len(masque_proxies)


def count_masque_nodes():
    """Read-only node count of the standalone pool.

    The scheduled scrape never rewrites warp-masque/: those files are static output
    generated once (and only refreshed on demand via `--sync-masque`).
    """
    index_path = os.path.join(MASQUE_DIR, 'index.json')
    try:
        with open(index_path, 'r', encoding='utf-8') as f:
            count = json.load(f).get('nodes')
        if isinstance(count, int) and count >= 0:
            return count
    except (OSError, ValueError, AttributeError):
        pass
    return len(load_masque_nodes())


def country_code(name):
    """Recover the country/region code from the flag emoji in a node name (🇺🇸 -> US)."""
    match = FLAG_PATTERN.search(name or '')
    if not match:
        return ''
    letters = ''.join(chr(ord(ch) - REGIONAL_BASE + ord('A'))
                      for ch in match.group(0))
    return letters if letters.isalpha() else ''


def _flag_emoji(code):
    return ''.join(chr(REGIONAL_BASE + ord(ch) - ord('A')) for ch in code)


def _sort_params(node):
    return tuple(sorted((key, str(value)) for key, value in node.items()
                        if key not in ('name', 'region')))


def assign_unique_names(nodes):
    """Normalize node names into a readable, unique form such as `🇺🇸 US-Vless-001`.

    Names from sources are full of ads (t.me channels, provider promotions), bare
    numbers, and timestamps, which look ugly and are indistinguishable in clients.
    Keep only the flag (set by the provider itself, more accurate than any guess)
    and protocol info; generate the index by a stable sort on protocol + server +
    port, so the same node gets the same name on every run and the order seen in
    clients stays stable.
    """
    nodes.sort(key=lambda node: (node['type'], node['server'], node['port'],
                                 _sort_params(node)))
    counters = {}
    for node in nodes:
        proto = TYPE_LABELS.get(node['type'], node['type'])
        index = counters.get(node['type'], 0) + 1
        counters[node['type']] = index

        code = country_code(node.get('name'))
        prefix = f"{_flag_emoji(code)} {code}-" if code else ''
        node['name'] = f"{prefix}{proto}-{index:03d}"
        node['region'] = code or 'ZZ'
    return nodes


def select_light_nodes(nodes):
    return [node for node in nodes
            if node['type'] in LIGHT_TYPES
            or (node['type'] == 'vless' and node.get('reality_pbk'))]


def select_fast_nodes(nodes, latency, limit=FAST_COUNT, max_ms=FAST_MAX_MS):
    """Pick the nodes with the fastest TCP handshake in this run.

    The sort key is "latency bucket + name" instead of raw milliseconds: handshake
    time for the same nodes naturally varies by tens of milliseconds between runs,
    and sorting by raw milliseconds would reshuffle the whole file every time.
    """
    candidates = []
    for node in nodes:
        elapsed = latency.get(health.endpoint_key(node))
        if elapsed and elapsed <= max_ms:
            candidates.append((elapsed // FAST_BUCKET_MS, elapsed, node['name'], node))
    candidates.sort(key=lambda item: (item[0], item[3]['type'], item[2]))
    return [item[3] for item in candidates[:limit]]


# --------------------------------------------------------------------------
# Clash output
# --------------------------------------------------------------------------

def build_clash_proxies(nodes):
    """Nodes -> Clash proxy list, each passing the whitelist gate."""
    proxies = []
    reasons = {}
    for node in nodes:
        proxy, reason = sanitize_clash_proxy(clash_proxy(node), node)
        if proxy is None:
            reasons[reason] = reasons.get(reason, 0) + 1
            continue
        proxies.append(proxy)
    if reasons:
        detail = ", ".join(f"{k}={v}" for k, v in sorted(reasons.items()))
        logging.warning(f"Skipped {sum(reasons.values())} nodes that would make mihomo reject the config ({detail})")
    return proxies


# Connectivity probe target: gstatic's 204 page is reliably reachable both inside
# and outside China and returns no body.
CANDIDATE_URL = 'https://www.gstatic.com/generate_204'

CLASH_RULES = [
    'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
    'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
    'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
    'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
    'IP-CIDR,100.64.0.0/10,DIRECT,no-resolve',
    # Use inline rules only: GEOSITE requires downloading geosite.dat, and when it
    # is unavailable mihomo rejects the entire config -- exactly in the scenario
    # where a proxy is needed most.
    'DOMAIN-SUFFIX,cn,DIRECT',
    'GEOIP,CN,DIRECT',
    'MATCH,🐟 Fallback',
]


def region_groups(proxies, region_map):
    """Create a url-test group for each of the most populated countries/regions.

    Group names use only the ISO code (🇭🇰 HK) without translation: region info
    comes entirely from the flag supplied by the source, and a translation table
    would only add another mapping to maintain and get wrong.
    """
    buckets = {}
    for proxy in proxies:
        code = region_map.get(proxy['name']) or ''
        if code and code != 'ZZ':
            buckets.setdefault(code, []).append(proxy['name'])

    ranked = sorted(buckets.items(), key=lambda item: (-len(item[1]), item[0]))
    groups = []
    for code, members in ranked[:REGION_MAX_GROUPS]:
        if len(members) < REGION_MIN_NODES:
            continue
        groups.append((f'{_flag_emoji(code)} {code}', sorted(members)))
    return groups


def clash_document(proxies, region_map=None):
    """Wrap the node list into a complete Clash config (with proxy groups and rules)."""
    names = [proxy['name'] for proxy in proxies]
    regions = region_groups(proxies, region_map or {})

    groups = [{'name': '🚀 Proxy', 'type': 'select',
               'proxies': ((['♻️ Auto'] if names else [])
                           + [name for name, _ in regions]
                           + ['DIRECT'] + names)}]
    if names:
        groups.append({'name': '♻️ Auto', 'type': 'url-test',
                       'url': CANDIDATE_URL,
                       'interval': 300, 'tolerance': 50, 'lazy': True,
                       'proxies': names})
    for group_name, members in regions:
        groups.append({'name': group_name, 'type': 'url-test',
                       'url': CANDIDATE_URL,
                       'interval': 300, 'tolerance': 50, 'lazy': True,
                       'proxies': members})
    groups.append({'name': '🐟 Fallback', 'type': 'select',
                   'proxies': ['🚀 Proxy', 'DIRECT']})

    return {
        'mixed-port': 7890,
        'allow-lan': False,
        'mode': 'rule',
        'log-level': 'info',
        'ipv6': False,
        'external-controller': '127.0.0.1:9090',
        'proxies': proxies,
        'proxy-groups': groups,
        'rules': CLASH_RULES,
    }


def write_clash_document(proxies, path, header, region_map=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    document = clash_document(proxies, region_map)
    dump_yaml(document, path, header=f'# {header}\n')


def write_clash_splits(proxies, chunk=None, directory=None):
    """Split nodes by protocol into several files for proxy-provider batch loading.

    Parsing more than two thousand nodes in a single file noticeably lags Stash /
    Shadowrocket on iOS; splitting into chunks of ≤300 nodes lets users subscribe
    only to the protocols they need.
    """
    chunk = max(1, int(chunk or SPLIT_CHUNK))
    split_dir = directory or SPLIT_DIR
    if os.path.isdir(split_dir):
        shutil.rmtree(split_dir)
    os.makedirs(split_dir, exist_ok=True)
    if not proxies:
        return []

    buckets = {}
    for proxy in proxies:
        buckets.setdefault(proxy['type'], []).append(proxy)

    written = []
    for ptype in sorted(buckets):
        items = buckets[ptype]
        for part_index, start in enumerate(range(0, len(items), chunk), 1):
            part = items[start:start + chunk]
            name = f'{ptype}-{part_index}.yaml'
            dump_yaml({'proxies': part}, os.path.join(split_dir, name),
                      header=f'# {ptype} part {part_index}, {len(part)} nodes, '
                             f'usable as a proxy-provider\n')
            written.append((name, len(part)))
    logging.info(f"Generated {len(written)} split files covering {len(proxies)} nodes")
    return written


def write_protocol_file(directory, name, items_set):
    """Write a set of share links as one-per-line text; return the number written."""
    if not items_set:
        return 0
    path = os.path.join(directory, f"{name}.txt")
    try:
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            for item in sorted(items_set):
                f.write(f"{item}\n")
    except OSError as e:
        logging.critical(f"Failed to write {path}: {e}")
        raise SystemExit(1)
    return len(items_set)


def write_base64_subscription(path, links):
    """Also emit a base64 subscription, which has the best compatibility with v2rayN / Karing."""
    body = ''.join(f"{link}\n" for link in sorted(links))
    encoded = base64.b64encode(body.encode('utf-8')).decode('ascii')
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(encoded + '\n')


def write_json(path, payload):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
        f.write('\n')


# --------------------------------------------------------------------------
# README
# --------------------------------------------------------------------------

HEALTH_LINES = {
    'disabled': "Health probe was not enabled for this run",
    'probe-unreliable': "Reachability was too low this run; the probe environment was deemed unreliable, so no nodes were dropped based on probe results",
    'too-many-dead': "Too many addresses refused connections this run; the probe environment was deemed unreliable, so no nodes were dropped based on probe results",
    'too-few-nodes': "Node sample was too small; no nodes were dropped based on probe results this run",
}


def health_line(health_summary):
    reason = health_summary.get('skipped_reason')
    if reason in HEALTH_LINES:
        return HEALTH_LINES[reason]
    checked = health_summary.get('checked')
    if not checked:
        return "Health probe was not enabled for this run"
    ratio = health_summary.get('alive_ratio') or 0
    return (f"Latest TCP probe: {health_summary.get('alive', 0)}/{checked} reachable"
            f" (<b>{ratio:.0%}</b>), {health_summary.get('dropped', 0)} refused addresses removed")


def generate_readme(convert_stats, github_repo_path=GITHUB_REPO_PATH,
                    github_branch=GITHUB_BRANCH):
    """Generate the README. It documents usage only; implementation details stay in code comments."""
    tz = pytz.timezone('Asia/Shanghai')
    now = datetime.now(tz)

    raw = (f"https://raw.githubusercontent.com/{github_repo_path}"
           f"/refs/heads/{github_branch}/configs")
    mirror = f"https://gh-proxy.com/{raw}"
    raw_masque = (f"https://raw.githubusercontent.com/{github_repo_path}"
                  f"/refs/heads/{github_branch}/warp-masque")
    mirror_masque = f"https://gh-proxy.com/{raw_masque}"
    light_count = convert_stats.get('light') or 0
    fast_count = convert_stats.get('fast') or 0
    masque_count = convert_stats.get('masque') or 0
    xhttp_count = convert_stats.get('xhttp') or 0

    # WARP MASQUE keeps its own folder and its own subscription links; nothing here
    # is mixed into the main configs/ files.
    masque_section = ''
    if masque_count:
        masque_section = f"""
## WARP MASQUE (separate subscription)

{masque_count} deduplicated Cloudflare WARP-over-MASQUE nodes (6 WARP accounts) live in their own [`warp-masque/`](https://github.com/{github_repo_path}/tree/{github_branch}/warp-masque) folder: the raw source files (`sources/`), the normalized node pool (`pool.yaml`) and the generated files below are kept completely separate from the main subscription above.

| Purpose | Link | Notes |
|:---|:---|:---|
| **Clash / mihomo** ({masque_count} nodes) | [`warp-masque/config.yaml`]({raw_masque}/config.yaml) · [Mirror]({mirror_masque}/config.yaml) | Full config: {masque_count} nodes + proxy groups + rules |
| Nodes only | [`warp-masque/proxies.yaml`]({raw_masque}/proxies.yaml) · [Mirror]({mirror_masque}/proxies.yaml) | Usable as a `proxy-provider` |
| Raw links | [`warp-masque/Masque.txt`]({raw_masque}/Masque.txt) · [Mirror]({mirror_masque}/Masque.txt) | `masque://` links for Shadowrocket / ClashMi |
| Split | [`warp-masque/split/masque-1.yaml`]({raw_masque}/split/masque-1.yaml) | ≤300 nodes per file |

> Requires **mihomo ≥ 1.19.20** (`type: masque` has been parsed by stable kernels since v1.19.20; older kernels reject the file with `unsupported proxy type: masque`). MASQUE runs over QUIC/UDP and is not part of the TCP probe. The `private-key` inside these files is the WARP account credential — treat it as public."""

    # When no probe ran (or everything timed out), fast.* is an empty file; leave it
    # out of the subscription table to avoid misleading users.
    fast_row = ''
    if fast_count:
        fast_row = (f"\n| **Low-latency** ({fast_count} nodes) | "
                    f"[`fast.yaml`]({raw}/clash/fast.yaml) | "
                    f"Fastest nodes by the latest TCP handshake |")

    xhttp_note = ''
    if xhttp_count:
        xhttp_note = (f"\n\n> The config contains <b>{xhttp_count}</b> `network: xhttp` nodes, "
                      f"which require mihomo ≥ 1.19 (Clash Verge Rev 1.7+ / FlClash 0.8+). "
                      f"Older versions will reject the entire config with `unsupported network`; "
                      f"switch to the light edition instead.")

    md = f"""# 🧩 Node-Configs

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/{github_repo_path}/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-{convert_stats.get('clash', 0)}-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/{github_repo_path}?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  Aggregates public proxy nodes and converts them into ready-to-import <b>Clash / mihomo</b> configs<br>
  Auto-updated every 12 hours · Last updated <b>{now:%Y-%m-%d %H:%M}</b><br>
  <sub>{health_line(convert_stats.get('health') or {})}</sub>
</p>

> **Please read the [Disclaimer](https://github.com/{github_repo_path}/blob/{github_branch}/DISCLAIMER.md) before use.**
> This project only aggregates data and converts formats. It does not operate any nodes and charges no fees, and it provides **no warranty of any kind**;
> freely published nodes are operated by unknown third parties, which can log, tamper with, or inject into your traffic.
> **Do not use these nodes to sign in to online banking, payment systems, government services, corporate intranets, or any other sensitive system.**

## Subscription

Paste the link into your client's "Subscription / Remote Config" field.

| Client | Link | Notes |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`]({raw}/clash/config.yaml) · [Mirror]({mirror}/clash/config.yaml) | Nodes + proxy groups + direct rules for China |
| **v2rayN / v2rayNG** | [`AllProtocols.txt`]({raw}/protocols/AllProtocols.txt) · [`base64`]({raw}/protocols/AllProtocols.b64.txt) | Raw share links (also works with Karing / Hiddify) |
| **Light** ({light_count} nodes) | [`light.yaml`]({raw}/clash/light.yaml) | hy2 / tuic / vless-reality only |{fast_row}

Nodes only, no rules: use [`proxies.yaml`]({raw}/clash/proxies.yaml) as a `proxy-provider`.

> If `raw.githubusercontent.com` reports `EOF` / `connection reset`, switch to the mirror address in the table above.
{masque_section}

## Client settings

- Port `7890`, control panel `127.0.0.1:9090`. Proxy groups: `🚀 Proxy` (manual node selection), `♻️ Auto` (global speed test picks the fastest), and region groups (such as `🇭🇰 HK`, shown only when a region has enough nodes).{xhttp_note}

## Output files

| Path | Contents |
|:---|:---|
| `configs/clash/config.yaml` | Full config |
| `configs/clash/{{light,fast}}.yaml` | Light / low-latency editions |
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

For the full terms — including intellectual property and redistribution restrictions, third-party source notices, security and privacy risk disclosures, limitation of liability and its legal boundaries, and notice-and-takedown procedures — see [`DISCLAIMER.md`](https://github.com/{github_repo_path}/blob/{github_branch}/DISCLAIMER.md). **Accessing, cloning, subscribing to, or using this project constitutes acceptance of all of its terms.**

Please report issues via [Issues](https://github.com/{github_repo_path}/issues).
"""

    try:
        with open(README_FILE, 'w', encoding='utf-8', newline='\n') as f:
            f.write(md)
        logging.info(f"Successfully generated {README_FILE}")
    except OSError as e:
        logging.critical(f"Failed to write {README_FILE}: {e}")
        raise SystemExit(1)


# --------------------------------------------------------------------------
# Statistics and circuit breaker
# --------------------------------------------------------------------------

def load_previous_stats():
    """Load statistics from the last successful run for the circuit breaker and source health."""
    try:
        with open(STATS_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def _stat_int(stats, *keys):
    for key in keys:
        try:
            value = int(stats.get(key) or 0)
        except (TypeError, ValueError):
            continue
        if value:
            return value
    return 0


def enforce_node_floor(available, links, previous_stats=None):
    """Abort when the usable node count drops sharply from the previous run.

    The metric is "nodes actually written to the Clash config". When upstream
    sources all go down, the script still "succeeds" with a few hundred nodes;
    committing it would overwrite thousands of valid nodes in the repository with
    a crippled version, so this gate must run before writing any files.
    """
    stats = previous_stats if previous_stats is not None else load_previous_stats()
    previous = _stat_int(stats, 'clash', 'converted')
    if previous < MIN_NODE_FLOOR:
        logging.info(f"Previous usable node count {previous} is below the circuit-breaker floor {MIN_NODE_FLOOR}, skipping check")
        return

    ratio = available / previous
    if ratio < MIN_NODE_RATIO:
        logging.critical(
            f"Circuit breaker: usable node count dropped from {previous} to {available} ({ratio:.0%}, "
            f"threshold {MIN_NODE_RATIO:.0%}); upstream sources may have largely failed or the probe "
            "environment is abnormal. No files were written and nothing will be committed. "
            f"If the drop is real, delete {os.path.basename(STATS_FILE)} or lower MIN_NODE_RATIO and re-run.")
        raise SystemExit(3)

    logging.info(f"Circuit breaker check passed: {available} usable nodes (previous {previous}, "
                 f"{ratio:.0%}, {links} links)")


def report_source_health(source_counts, previous_stats):
    """Track consecutive zero-output runs per source and flag problem sources in Actions logs.

    `sources_ok` only checks "did it return content", so a 404 page counts as
    success and a silently dead source gives no signal. Here we judge by "nodes
    parsed": 2 consecutive zeros mark it red.
    """
    streaks = previous_stats.get('source_zero_streak')
    streaks = streaks if isinstance(streaks, dict) else {}

    new_streaks = {}
    for url, count in source_counts.items():
        try:
            streak = int(streaks.get(url) or 0)
        except (TypeError, ValueError):
            streak = 0
        if count:
            new_streaks[url] = 0
            continue
        streak += 1
        new_streaks[url] = streak
        if streak >= 2:
            logging.error(f"Source returned 0 nodes for {streak} consecutive runs: {url}")
            print(f"::error::Node source returned 0 nodes for {streak} consecutive runs: {url}")
        else:
            logging.warning(f"Source returned 0 nodes this run: {url}")
            print(f"::warning::Node source returned 0 nodes this run: {url}")
    return new_streaks


def save_stats(payload):
    try:
        with open(STATS_FILE, 'w', encoding='utf-8', newline='\n') as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
            f.write('\n')
        logging.info(f"Saved stats to {STATS_FILE}")
    except OSError as e:
        logging.critical(f"Failed to write {STATS_FILE}: {e}")
        raise SystemExit(1)


# --------------------------------------------------------------------------
# Main pipeline
# --------------------------------------------------------------------------

def filter_subset(proxy_list, wanted_names, key):
    """Pick a subset by name from already-gated entries (shared by light / fast)."""
    return [item for item in proxy_list if item[key] in wanted_names]


async def main(args):
    if getattr(args, 'sync_masque', False):
        # On-demand regeneration of warp-masque/ only; nothing else is scraped or written.
        masque_count = write_masque_outputs()
        logging.info(f"WARP MASQUE sync finished: {masque_count} nodes")
        return

    if not os.path.exists(URLS_FILE) or not os.path.exists(KEYWORDS_FILE):
        # Returning silently would let CI "pass" validation with the stale configs
        # already in the repository and commit an empty no-op run.
        logging.critical("Input files not found: %s / %s", URLS_FILE, KEYWORDS_FILE)
        raise SystemExit(1)

    urls = load_urls(URLS_FILE)
    if not urls:
        logging.critical(f"No valid source URLs in {URLS_FILE}")
        raise SystemExit(1)

    with open(KEYWORDS_FILE, 'r', encoding='utf-8') as f:
        all_patterns = json.load(f)

    protocol_patterns = {category: patterns
                         for category, patterns in all_patterns.items()
                         if category in PROTOCOL_CATEGORIES}
    missing = [c for c in PROTOCOL_CATEGORIES if c not in protocol_patterns]
    if missing:
        logging.critical(f"key.json is missing regexes for these protocols: {', '.join(missing)}")
        raise SystemExit(1)

    logging.info(f"Loaded {len(urls)} URLs and "
                 f"{len(protocol_patterns)} protocol categories from key.json.")

    sem = asyncio.Semaphore(CONCURRENT_REQUESTS)

    async def fetch_with_sem(session, url_to_fetch):
        async with sem:
            return await fetch_url(session, url_to_fetch)

    timeout = aiohttp.ClientTimeout(total=REQUEST_TIMEOUT * FETCH_RETRIES + 10)
    headers = {'User-Agent': USER_AGENT, 'Accept': '*/*'}
    async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
        fetched_pages = await asyncio.gather(*(fetch_with_sem(session, u) for u in urls))

    final_configs = {category: set() for category in protocol_patterns}
    filter_totals = {'i_love_': 0, 'percent25': 0, 'too_long': 0,
                     'double_encoded': 0, 'reclassified': 0}
    # Nodes parsed per source: 0 means the source is dead; "did it return content"
    # alone cannot detect that.
    source_counts = {url: 0 for url in urls}

    logging.info("Processing pages for config extraction...")
    for url, text in fetched_pages:
        if not text:
            logging.warning(f"No content parsed from: {url}")
            continue
        page_matches, stats = find_matches(text, protocol_patterns)
        page_total = 0
        for category, configs in page_matches.items():
            final_configs[category].update(configs)
            page_total += len(configs)
        for key, value in stats.items():
            filter_totals[key] += value
        source_counts[url] = page_total
        logging.info(f"Parsed {page_total} configs from {url}")

    filtered = {k: v for k, v in filter_totals.items() if k != 'reclassified' and v}
    if filtered:
        logging.info("Filtered out: " + ", ".join(f"{k}={v}" for k, v in filtered.items()))
    if filter_totals['reclassified']:
        logging.info(f"Reclassified {filter_totals['reclassified']} mislabeled "
                     f"ss:// configs as vless://")

    extracted_links = set()
    for configs in final_configs.values():
        extracted_links.update(configs)

    previous_stats = load_previous_stats()
    source_streaks = report_source_health(source_counts, previous_stats)

    # Parse into unified nodes; probing happens before naming so indices stay contiguous.
    nodes, skipped, valid_links = collect_nodes(final_configs)
    collected = len(nodes)

    if args.skip_health:
        health.ENABLED = False
    nodes, health_summary, latency = await health.check(nodes)
    assign_unique_names(nodes)
    region_map = {node['name']: node['region'] for node in nodes}

    proxies = build_clash_proxies(nodes)
    # Compute everything in memory before writing: a circuit-breaker trip must not
    # leave a half-written set of files behind.
    enforce_node_floor(len(proxies), len(extracted_links), previous_stats)

    light_names = {node['name'] for node in select_light_nodes(nodes)}
    fast_names = {node['name'] for node in select_fast_nodes(nodes, latency)}

    for directory in (CLASH_DIR,):
        os.makedirs(directory, exist_ok=True)
    # Rebuild the protocol directory from scratch so removed protocols leave no stale files.
    if os.path.isdir(PROTOCOL_DIR):
        shutil.rmtree(PROTOCOL_DIR)
    os.makedirs(PROTOCOL_DIR, exist_ok=True)

    for category in PROTOCOL_CATEGORIES:
        write_protocol_file(PROTOCOL_DIR, category,
                            final_configs.get(category, set()) & valid_links)
    write_protocol_file(PROTOCOL_DIR, "AllProtocols", valid_links)
    write_base64_subscription(os.path.join(PROTOCOL_DIR, 'AllProtocols.b64.txt'),
                              valid_links)

    header = 'Auto-generated by Node-Configs. Use with the mihomo / Clash.Meta core.'
    write_clash_document(proxies, os.path.join(CLASH_DIR, 'config.yaml'), header,
                         region_map)
    dump_yaml({'proxies': proxies}, os.path.join(CLASH_DIR, 'proxies.yaml'),
              header='# Auto-generated by Node-Configs. Usable as a proxy-provider.\n')

    light_proxies = filter_subset(proxies, light_names, 'name')
    fast_proxies = filter_subset(proxies, fast_names, 'name')
    write_clash_document(light_proxies, os.path.join(CLASH_DIR, 'light.yaml'),
                         'Auto-generated by Node-Configs (light edition: hy2 / tuic / vless-reality)',
                         region_map)
    write_clash_document(fast_proxies, os.path.join(CLASH_DIR, 'fast.yaml'),
                         'Auto-generated by Node-Configs (low-latency edition: fastest nodes by the latest TCP handshake)',
                         region_map)

    splits = write_clash_splits(proxies)
    health.save_status(health_summary, STATUS_FILE)

    # WARP MASQUE stays untouched: its folder is static output and is only rebuilt
    # on demand (`--sync-masque`, run by the separate warp-masque-sync workflow).
    masque_count = count_masque_nodes()

    regions, type_counts = {}, {}
    for node in nodes:
        regions[node['region']] = regions.get(node['region'], 0) + 1
        type_counts[node['type']] = type_counts.get(node['type'], 0) + 1

    write_json(INDEX_FILE, {
        'updated_at': datetime.now(pytz.timezone('Asia/Shanghai')).strftime('%Y-%m-%d %H:%M:%S'),
        'links': len(valid_links),
        'clash': len(proxies),
        'light': len(light_proxies),
        'fast': len(fast_proxies),
        'splits': len(splits),
        'protocols': dict(sorted(type_counts.items())),
        'regions': dict(sorted(regions.items())),
    })

    if skipped:
        logging.info("Unconvertible links: " +
                     ", ".join(f"{k}={v}" for k, v in sorted(skipped.items())))

    convert_stats = {
        'converted': collected,
        'clash': len(proxies),
        'masque': masque_count,
        'light': len(light_proxies),
        'fast': len(fast_proxies),
        'xhttp': sum(1 for proxy in proxies if proxy.get('network') == 'xhttp'),
        'health': health_summary,
    }
    generate_readme(convert_stats)

    payload = {
        'updated_at': datetime.now(pytz.timezone('Asia/Shanghai')).strftime('%Y-%m-%d %H:%M:%S'),
        'links': len(valid_links),
        'extracted': len(extracted_links),
        'collected': collected,
        'clash': len(proxies),
        'masque': masque_count,
        'light': len(light_proxies),
        'fast': len(fast_proxies),
        'splits': len(splits),
        'sources_ok': sum(1 for _, text in fetched_pages if text),
        'sources_total': len(urls),
        'skipped': skipped,
        'health': {key: health_summary.get(key, 0) for key in
                   ('checked', 'alive', 'unreachable', 'unknown',
                    'alive_ratio', 'dropped', 'skipped_reason')
                   if health_summary.get(key) not in (None, 0, '')},
        'sources': dict(sorted(source_counts.items())),
        'source_zero_streak': dict(sorted(source_streaks.items())),
    }
    save_stats(payload)

    logging.info(f"Links: extracted={len(extracted_links)} usable={len(valid_links)} unique={collected}")
    logging.info(f"Nodes: parsed={collected} clash={len(proxies)} "
                 f"masque={masque_count} "
                 f"light={len(light_proxies)} "
                 f"fast={len(fast_proxies)} splits={len(splits)}")
    logging.info(f"Sources: {payload['sources_ok']}/{len(urls)} fetched")
    logging.info("--- Script Finished ---")


def parse_args():
    parser = argparse.ArgumentParser(description='Scrape public nodes and generate Clash configs')
    parser.add_argument('--skip-health', action='store_true',
                        help='Skip the TCP health probe (for local debugging; the fast edition will be empty)')
    parser.add_argument('--sync-masque', action='store_true',
                        help='Only rebuild the standalone warp-masque/ folder from pool.yaml and exit '
                             '(not run by the scheduled scrape; warp-masque/ is static output)')
    return parser.parse_args()


if __name__ == "__main__":
    asyncio.run(main(parse_args()))