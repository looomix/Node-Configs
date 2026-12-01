"""Node-Configs 主流程。

抓取 urls.txt 里的公开订阅源 -> 提取分享链接 -> 解析成统一节点 -> TCP 存活探测
-> 按客户端白名单过滤 -> 生成 Clash / sing-box 配置 -> 写 README 与统计。

用法：
    python Files/scrip.py                 # CI 默认：全量生成
    python Files/scrip.py --skip-health   # 本地调试：跳过网络探测，快很多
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
from bs4 import BeautifulSoup

import health
from converters import (clash_proxy, is_valid_ss, parse_uri,
                        sanitize_clash_proxy, sanitize_singbox_outbound,
                        singbox_outbound)
from yaml_utils import dump_yaml

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, '..'))

URLS_FILE = os.path.join(SCRIPT_DIR, 'urls.txt')
KEYWORDS_FILE = os.path.join(SCRIPT_DIR, 'key.json')
PROTOCOL_DIR = os.path.join(PROJECT_ROOT, 'configs/protocols')
CLASH_DIR = os.path.join(PROJECT_ROOT, 'configs/clash')
SPLIT_DIR = os.path.join(CLASH_DIR, 'split')
SINGBOX_DIR = os.path.join(PROJECT_ROOT, 'configs/singbox')
STATUS_FILE = os.path.join(PROJECT_ROOT, 'configs/status.json')
INDEX_FILE = os.path.join(PROJECT_ROOT, 'configs/index.json')
README_FILE = os.path.join(PROJECT_ROOT, 'README.md')
STATS_FILE = os.path.join(PROJECT_ROOT, 'stats.json')

REQUEST_TIMEOUT = 20
CONCURRENT_REQUESTS = 10
FETCH_RETRIES = 3
MAX_CONFIG_LENGTH = 1500
MIN_PERCENT25_COUNT = 15

# 分片：单文件节点太多时手机端解析会明显变慢，按协议切成每片不超过 N 个
SPLIT_CHUNK = int(os.environ.get('SPLIT_CHUNK', '300'))

# 熔断参数：可用节点数低于上次的 60% 且上次已超过 300 个时视为异常，直接中止
MIN_NODE_RATIO = float(os.environ.get('MIN_NODE_RATIO', '0.6'))
MIN_NODE_FLOOR = int(os.environ.get('MIN_NODE_FLOOR', '300'))

# 低延迟子集：只收本次 TCP 握手 800ms 内、按耗时排序的前 N 个
FAST_COUNT = int(os.environ.get('FAST_COUNT', '200'))
FAST_MAX_MS = int(os.environ.get('FAST_MAX_MS', '800'))
# 排序用的耗时分桶：同一桶内按名字排，避免几毫秒的抖动就让整个文件重排
FAST_BUCKET_MS = 100

GITHUB_REPO_PATH = os.environ.get('REPO_SLUG', 'looomix/Node-Configs')
GITHUB_BRANCH = os.environ.get('REPO_BRANCH', 'main')

USER_AGENT = f'Mozilla/5.0 (compatible; Node-Configs/2.1; +https://github.com/{GITHUB_REPO_PATH})'

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(levelname)s - %(message)s')

# WireGuard 不在列表里：分享链接没有统一的 wireguard:// 语法，无法可靠还原
# 公私钥与对端信息，抓进来也只会 100% 转换失败，所以连采集都不做。
PROTOCOL_CATEGORIES = [
    "Vmess", "Vless", "Trojan", "ShadowSocks", "ShadowSocksR",
    "Tuic", "Hysteria2",
]

# 用于判断一段文本是否真的是订阅内容
PROTOCOL_MARKERS = (
    'vmess://', 'vless://', 'trojan://', 'ss://', 'ssr://',
    'shadowsocks://', 'tuic://', 'tuic5://', 'hy2://', 'hysteria2://',
)

SCHEME_BOUNDARY = re.compile(
    r'(?=(?:vmess|vless|trojan|ssr|ss|shadowsocks|hysteria2|hy2|tuic5|tuic)://)',
    re.IGNORECASE,
)

# scheme 名按长度倒序，用于判断某个 `xx://` 是否其实是更长 scheme 的尾巴
SCHEME_NAMES = ('shadowsocks', 'hysteria2', 'trojan', 'vless', 'vmess',
                'tuic5', 'tuic', 'ssr', 'hy2', 'ss')

SCHEME_TO_CATEGORY = {
    'vmess': 'Vmess',
    'vless': 'Vless',
    'trojan': 'Trojan',
    'ss': 'ShadowSocks',
    'shadowsocks': 'ShadowSocks',
    'ssr': 'ShadowSocksR',
    'tuic': 'Tuic',
    'tuic5': 'Tuic',
    'hy2': 'Hysteria2',
    'hysteria2': 'Hysteria2',
}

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
}

# 移动端轻量版保留的协议：hysteria2 / tuic 走 QUIC，弱网下握手成功率最高；
# vless 只留 REALITY（不需要自签证书，被中间设备干扰的概率最低）。
LIGHT_TYPES = frozenset({'hysteria2', 'tuic'})


# --------------------------------------------------------------------------
# 抓取与文本归一
# --------------------------------------------------------------------------

def decode_base64_subscription(text):
    """整段响应若是 base64 订阅内容则解码为明文，否则返回 None。"""
    if not isinstance(text, str) or not text.strip():
        return None
    # base64 字母表里没有 `:`，已经带 `://` 的一定是明文，不必再试解码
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

    # 解码结果必须确实包含节点链接，避免把普通文本误判为 base64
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
    # stripped_strings 逐行取文本，避免嵌套标签导致的重复
    parts = list(soup.stripped_strings)
    # 部分源站把链接只放在 href / textarea 里，正文中看不到，需要单独捞出来
    for tag in soup.find_all(['a', 'textarea', 'input']):
        for attr in ('href', 'value'):
            value = tag.get(attr)
            if value and '://' in value:
                parts.append(value)
    return '\n'.join(parts)


def normalize_body(body, content_type):
    """把响应体统一转换成待匹配的纯文本，兼容 HTML 页面与 base64 订阅。"""
    text = body.decode('utf-8', 'ignore')
    looks_like_html = 'html' in (content_type or '').lower() and '<' in text

    if looks_like_html:
        plain_text = extract_text_from_html(text)
        decoded = decode_base64_subscription(text)
        # 页面被 base64 包裹时，解码后的节点会更多
        if decoded and decoded.count('://') > plain_text.count('://'):
            return decoded
        return plain_text

    decoded = decode_base64_subscription(text)
    return decoded or text


def load_urls(path):
    """读取源列表：忽略空行与 `#` 注释，去重且保持顺序。"""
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
# 链接提取与清洗
# --------------------------------------------------------------------------

def filter_reason(config):
    """返回被过滤的原因；返回 None 表示保留。"""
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
    """部分源站把 Vless 节点错写成 ss://，这里做识别。

    合法的 Shadowsocks 凭据必须能解出「已知加密方式:密码」，不可能是一个裸
    UUID；因此「解不出 SS 凭据 + 凭据是 UUID + 带 vless 参数」基本可判定为错标。
    """
    if not config.startswith('ss://'):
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
    """判断 position 处的 `token://` 是不是更长 scheme 的尾巴（`vless://` 里的 `ss://`）。"""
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
    """源站偶尔把两条链接直接粘在一起，这里按 scheme 边界拆开。

    注意 `vless://` / `vmess://` 的第 4 个字符起就是 `ss://`，直接把零宽断言
    当分隔符用会把 `vless://a` 切成 `vle` + `ss://a`，两条节点一起报废。
    所以每个候选位置都要先回看，确认它不是更长 scheme 的尾巴。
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
    """根据 scheme 判断一条链接属于哪个协议分类。"""
    if '://' not in config:
        return None
    return SCHEME_TO_CATEGORY.get(config.split('://', 1)[0].lower())


def find_matches(text, protocol_patterns):
    """按协议正则提取节点，并统计被过滤掉的条目。"""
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
                    # 粘连拆分后，每条链接必须归到自己 scheme 对应的分类
                    if not item or category_of(item) != category:
                        continue
                    reason = filter_reason(item)
                    if reason:
                        stats[reason] += 1
                        continue
                    found.add(item)
        if found:
            matches[category] = found

    # 把被源站错标成 ss:// 的 Vless 节点归位，避免生成无法使用的链接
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
# 节点整理
# --------------------------------------------------------------------------

def collect_nodes(final_configs):
    """把各协议链接解析成统一节点。

    返回 (nodes, skipped_by_protocol, valid_links)：
      nodes       去重后的节点（同名同参数只留一份）；
      skipped     各协议无法解析的条数；
      valid_links 能解析的原始链接集合 —— 协议文件只输出这些，
                  避免把残片写进 AllProtocols.txt 让客户端导入报错。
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


def country_code(name):
    """从节点名里的国旗 emoji 还原国家/地区代码（🇺🇸 -> US）。"""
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
    """把节点名规范成 `🇺🇸 US-Vless-001` 这种可读且唯一的形式。

    源站给的节点名里混着大量广告（t.me 频道、机场推广）、纯编号和时间戳，
    直接显示在客户端里既难看也无法分辨。这里只保留国旗（服务商自己标的，
    比任何猜测都准）与协议信息，序号按协议 + 地址 + 端口稳定排序生成，
    保证每次运行同一节点拿到的名字不变，Clash 与 sing-box 两边也一致。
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
    """挑出本次 TCP 握手最快的节点。

    排序键用「耗时分桶 + 名字」而不是原始毫秒数：同一批节点两次运行的
    握手耗时相差几十毫秒很正常，直接按毫秒排会让整份文件每次都重排。
    """
    candidates = []
    for node in nodes:
        elapsed = latency.get(health.endpoint_key(node))
        if elapsed and elapsed <= max_ms:
            candidates.append((elapsed // FAST_BUCKET_MS, elapsed, node['name'], node))
    candidates.sort(key=lambda item: (item[0], item[3]['type'], item[2]))
    return [item[3] for item in candidates[:limit]]


# --------------------------------------------------------------------------
# Clash / sing-box 输出
# --------------------------------------------------------------------------

def build_clash_proxies(nodes):
    """节点 -> Clash proxy 列表，每个都过了白名单闸。"""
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
        logging.warning(f"跳过 {sum(reasons.values())} 个会让 mihomo 拒绝加载的节点（{detail}）")
    return proxies


def build_singbox_outbounds(nodes):
    """节点 -> sing-box outbound 列表，每个都过了白名单闸。"""
    outbounds = []
    reasons = {}
    for node in nodes:
        outbound, reason = sanitize_singbox_outbound(singbox_outbound(node), node)
        if outbound is None:
            reasons[reason] = reasons.get(reason, 0) + 1
            continue
        outbounds.append(outbound)
    if reasons:
        detail = ", ".join(f"{k}={v}" for k, v in sorted(reasons.items()))
        logging.warning(f"跳过 {sum(reasons.values())} 个 sing-box 不支持的节点（{detail}）")
    return outbounds


# 连通性探针：gstatic 的 204 页面在国内外都稳定可达，且不返回正文
CANDIDATE_URL = 'https://www.gstatic.com/generate_204'

CLASH_RULES = [
    'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
    'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
    'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
    'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
    'IP-CIDR,100.64.0.0/10,DIRECT,no-resolve',
    # 只写内联规则：GEOSITE 需要额外下载 geosite.dat，拿不到时 mihomo 会
    # 连整份配置一起拒绝加载 —— 而这恰好是最需要代理的场景
    'DOMAIN-SUFFIX,cn,DIRECT',
    'GEOIP,CN,DIRECT',
    'MATCH,🐟 漏网之鱼',
]

# sing-box 没有规则库时只能写内联规则；这里只保留「私网 / 国内 / DNS 直连」，
# 其余全部交给 final，保持配置可离线加载（不依赖 rule_set 的远程下载）。
# 同理只写内联规则：geoip / rule_set 都要在启动时下载数据库，失败即停止启动。
SINGBOX_RULES = [
    {'ip_is_private': True, 'outbound': 'DIRECT'},
    {'protocol': 'dns', 'outbound': 'DIRECT'},
    {'domain_suffix': ['.cn'], 'outbound': 'DIRECT'},
]


def clash_document(proxies):
    """把节点列表包成一份完整的 Clash 配置（含策略组与规则）。"""
    names = [proxy['name'] for proxy in proxies]

    groups = [{'name': '🚀 节点选择', 'type': 'select',
               'proxies': (['♻️ 自动选择'] if names else []) + ['DIRECT'] + names}]
    if names:
        groups.append({'name': '♻️ 自动选择', 'type': 'url-test',
                       'url': CANDIDATE_URL,
                       'interval': 300, 'tolerance': 50, 'lazy': True,
                       'proxies': names})
    groups.append({'name': '🐟 漏网之鱼', 'type': 'select',
                   'proxies': ['🚀 节点选择', 'DIRECT']})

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


def singbox_document(outbounds_nodes):
    tags = [outbound['tag'] for outbound in outbounds_nodes]

    outbounds = [{'type': 'selector', 'tag': '🚀 节点选择',
                  'outbounds': ((['♻️ 自动选择'] if tags else []) + ['DIRECT'] + tags)}]
    if tags:
        outbounds.append({'type': 'urltest', 'tag': '♻️ 自动选择',
                          'outbounds': tags, 'url': CANDIDATE_URL,
                          'interval': '5m', 'tolerance': 50})
    outbounds.extend(outbounds_nodes)
    outbounds.append({'type': 'direct', 'tag': 'DIRECT'})
    outbounds.append({'type': 'block', 'tag': 'BLOCK'})

    return {
        'log': {'level': 'info', 'timestamp': True},
        'inbounds': [
            {'type': 'mixed', 'tag': 'mixed-in',
             'listen': '127.0.0.1', 'listen_port': 2080},
        ],
        'outbounds': outbounds,
        'route': {
            'rules': SINGBOX_RULES,
            'final': '🚀 节点选择',
            'auto_detect_interface': True,
        },
        'experimental': {'cache_file': {'enabled': True}},
    }


def write_clash_document(proxies, path, header):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    dump_yaml(clash_document(proxies), path, header=f'# {header}\n')


def write_clash_splits(proxies, chunk=None):
    """按协议把节点切成若干片，供 proxy-provider 分批加载。

    单文件两千多个节点在 iOS 的 Stash / Shadowrocket 里解析会明显卡顿，
    切成每片 ≤300 个后可以只订阅自己需要的协议。
    """
    chunk = max(1, int(chunk or SPLIT_CHUNK))
    if os.path.isdir(SPLIT_DIR):
        shutil.rmtree(SPLIT_DIR)
    os.makedirs(SPLIT_DIR, exist_ok=True)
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
            dump_yaml({'proxies': part}, os.path.join(SPLIT_DIR, name),
                      header=f'# {ptype} 第 {part_index} 片，{len(part)} 个节点，'
                             f'可作为 proxy-provider\n')
            written.append((name, len(part)))
    logging.info(f"生成 {len(written)} 个分片，共覆盖 {len(proxies)} 个节点")
    return written


def write_protocol_file(directory, name, items_set):
    """把一组分享链接写成每行一条的文本；返回写入条数。"""
    if not items_set:
        return 0
    path = os.path.join(directory, f"{name}.txt")
    try:
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            for item in sorted(items_set):
                f.write(f"{item}\n")
    except OSError as e:
        logging.critical(f"写入 {path} 失败：{e}")
        raise SystemExit(1)
    return len(items_set)


def write_base64_subscription(path, links):
    """额外出一份 base64 订阅，v2rayN / Karing 对它的兼容性最好。"""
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
    'disabled': "本次运行未启用存活探测",
    'probe-unreliable': "本次探测连通率过低，判定为探测环境异常，未按探测结果剔除",
    'too-many-dead': "本次探测拒绝连接的地址过多，判定为探测环境异常，未按探测结果剔除",
    'too-few-nodes': "节点样本过少，本次未按探测结果剔除",
}


def health_line(health_summary):
    reason = health_summary.get('skipped_reason')
    if reason in HEALTH_LINES:
        return HEALTH_LINES[reason]
    checked = health_summary.get('checked')
    if not checked:
        return "本次运行未启用存活探测"
    ratio = health_summary.get('alive_ratio') or 0
    return (f"最近一次 TCP 探测：{health_summary.get('alive', 0)}/{checked} 可连通"
            f"（<b>{ratio:.0%}</b>），已剔除 {health_summary.get('dropped', 0)} 个拒绝连接的地址")


def generate_readme(convert_stats, github_repo_path=GITHUB_REPO_PATH,
                    github_branch=GITHUB_BRANCH):
    """生成 README。只写「怎么用」，实现细节留在代码注释里。"""
    tz = pytz.timezone('Asia/Shanghai')
    now = datetime.now(tz)

    raw = (f"https://raw.githubusercontent.com/{github_repo_path}"
           f"/refs/heads/{github_branch}/configs")
    mirror = f"https://gh-proxy.com/{raw}"
    light_count = convert_stats.get('light') or 0
    fast_count = convert_stats.get('fast') or 0
    xhttp_count = convert_stats.get('xhttp') or 0

    # 没有跑探测（或全部超时）时 fast.* 是空文件，不放进订阅表格免得误导
    fast_row = ''
    if fast_count:
        fast_row = (f"\n| **低延迟**（{fast_count} 节点） | "
                    f"[`fast.yaml`]({raw}/clash/fast.yaml) · "
                    f"[`fast.json`]({raw}/singbox/fast.json) | "
                    f"本次 TCP 握手最快的节点 |")

    xhttp_note = ''
    if xhttp_count:
        xhttp_note = (f"\n\n> 配置里有 <b>{xhttp_count}</b> 个 `network: xhttp` 节点，"
                      f"需要 mihomo ≥ 1.19（Clash Verge Rev 1.7+ / FlClash 0.8+）。"
                      f"版本过低会因 `unsupported network` 拒绝加载整份配置，"
                      f"改用轻量版即可。")

    md = f"""# 🧩 Node-Configs

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/{github_repo_path}/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-{convert_stats.get('clash', 0)}-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/{github_repo_path}?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  聚合公开节点，转换成 <b>Clash / mihomo</b> 与 <b>sing-box</b> 可直接导入的配置<br>
  每 12 小时自动更新 · 最后更新 <b>{now:%Y-%m-%d %H:%M}</b><br>
  <sub>{health_line(convert_stats.get('health') or {})}</sub>
</p>

## 订阅

把链接粘贴到客户端的「订阅 / 远程配置」即可。

| 客户端 | 链接 | 说明 |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`]({raw}/clash/config.yaml) · [镜像]({mirror}/clash/config.yaml) | 节点 + 策略组 + 国内直连规则 |
| **sing-box** | [`config.json`]({raw}/singbox/config.json) · [镜像]({mirror}/singbox/config.json) | mixed 入站 + selector / urltest |
| **v2rayN / v2rayNG**<br><sub>Karing · Hiddify</sub> | [`AllProtocols.txt`]({raw}/protocols/AllProtocols.txt) · [`base64`]({raw}/protocols/AllProtocols.b64.txt) | 原始分享链接 |
| **轻量版**（{light_count} 节点） | [`light.yaml`]({raw}/clash/light.yaml) · [`light.json`]({raw}/singbox/light.json) | 只含 hy2 / tuic / vless-reality |{fast_row}

只要节点、不要规则：Clash 用 [`proxies.yaml`]({raw}/clash/proxies.yaml)（可作 `proxy-provider`），
sing-box 用 [`outbounds.json`]({raw}/singbox/outbounds.json)。

> 直连 `raw.githubusercontent.com` 失败（报 `EOF` / `connection reset`）时，
> 把链接开头的 `https://raw.githubusercontent.com/` 换成本表右列的 `https://gh-proxy.com/https://raw.githubusercontent.com/` 即可。

## 客户端设置

- **Clash / mihomo**：混合端口 `7890`，控制面板 `127.0.0.1:9090`。策略组选 `🚀 节点选择`（手动）或 `♻️ 自动选择`（每 5 分钟测速取最快）。
- **sing-box**：mixed 入站 `127.0.0.1:2080`（HTTP + SOCKS5），改端口见 `inbounds[0].listen_port`。{xhttp_note}

## 输出文件

| 路径 | 内容 |
|:---|:---|
| `configs/clash/config.yaml` | 完整配置 |
| `configs/clash/{{light,fast}}.yaml` | 轻量版 / 低延迟版 |
| `configs/clash/proxies.yaml` | 仅节点，可作 `proxy-provider` |
| `configs/clash/split/` | 按协议分片，每片 ≤300 节点 |
| `configs/singbox/config.json` | 完整配置 |
| `configs/singbox/{{light,fast}}.json` | 轻量版 / 低延迟版 |
| `configs/singbox/outbounds.json` | 仅出站，可合并进已有配置 |
| `configs/protocols/` | 原始分享链接，按协议分文件 |
| `configs/status.json` | 最近一次存活探测结果 |
| `configs/index.json` | 节点数、协议与地区分布 |

## 工作原理

1. 抓取 `Files/urls.txt` 中的源（支持 base64 订阅与 HTML 页面）；
2. 按 `Files/key.json` 的正则提取链接，去重、拆分粘连链接、纠正错标协议；
3. 解析成统一节点结构，按 `国旗 + 协议 + 序号` 重命名；
4. TCP 连通性探测，剔除端口拒绝与域名解析失败的地址；
5. 按 mihomo / sing-box 的白名单过滤字段，生成各份配置；
6. `pytest` + `check_config.py` + 真实内核（mihomo、sing-box）加载校验；
   任一步失败都不会提交。

可用节点数比上次下降超过 40% 时判定为上游异常，本次直接失败、不写入任何文件。

## 免责声明

本项目只做公开数据的聚合与格式转换，不托管、不提供、不保证任何节点。
节点均来自互联网公开来源，请在遵守所在地法律法规的前提下使用，风险自负。
问题请提交 [Issues](https://github.com/{github_repo_path}/issues)。
"""

    try:
        with open(README_FILE, 'w', encoding='utf-8', newline='\n') as f:
            f.write(md)
        logging.info(f"Successfully generated {README_FILE}")
    except OSError as e:
        logging.critical(f"Failed to write {README_FILE}: {e}")
        raise SystemExit(1)


# --------------------------------------------------------------------------
# 统计与熔断
# --------------------------------------------------------------------------

def load_previous_stats():
    """读取上一次成功运行的统计，用于熔断对比与源健康度累计。"""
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
    """可用节点数较上次骤降时中止。

    口径是「真正写进 Clash 配置的节点数」。上游源集体挂掉时脚本仍会「成功」
    产出几百个节点，若直接提交就会把仓库里上千个有效节点覆盖成残缺版本，
    所以这道闸必须在写文件之前。
    """
    stats = previous_stats if previous_stats is not None else load_previous_stats()
    previous = _stat_int(stats, 'clash', 'converted')
    if previous < MIN_NODE_FLOOR:
        logging.info(f"上次可用节点数 {previous} 低于熔断基线 {MIN_NODE_FLOOR}，跳过检查")
        return

    ratio = available / previous
    if ratio < MIN_NODE_RATIO:
        logging.critical(
            f"熔断：可用节点数从 {previous} 降到 {available}（{ratio:.0%}，"
            f"阈值 {MIN_NODE_RATIO:.0%}），疑似上游源大面积失败或探测环境异常。"
            "本次未写入任何文件，也不会提交。"
            f"确认是真实下降可删除 {os.path.basename(STATS_FILE)} 或调低 MIN_NODE_RATIO 后重跑。")
        raise SystemExit(3)

    logging.info(f"熔断检查通过：{available} 个可用节点（上次 {previous}，"
                 f"{ratio:.0%}，链接 {links} 条）")


def report_source_health(source_counts, previous_stats):
    """累计每个源连续零产出的次数，并把问题源标进 Actions 日志。

    `sources_ok` 只看「有没有返回内容」，返回一页 404 也算成功，源悄悄失效时
    没有任何信号。这里按「解析出的节点数」判断：连续 2 次为 0 就标红。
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
            logging.error(f"源连续 {streak} 次解析出 0 个节点：{url}")
            print(f"::error::节点源连续 {streak} 次解析出 0 个节点：{url}")
        else:
            logging.warning(f"源本次解析出 0 个节点：{url}")
            print(f"::warning::节点源本次解析出 0 个节点：{url}")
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
# 主流程
# --------------------------------------------------------------------------

def filter_subset(proxy_list, wanted_names, key):
    """按名字集合从已过闸的条目里挑子集（light / fast 共用）。"""
    return [item for item in proxy_list if item[key] in wanted_names]


async def main(args):
    if not os.path.exists(URLS_FILE) or not os.path.exists(KEYWORDS_FILE):
        # 静默 return 会让 CI 继续用仓库里的旧配置"通过"校验并提交无变化的空跑
        logging.critical("Input files not found: %s / %s", URLS_FILE, KEYWORDS_FILE)
        raise SystemExit(1)

    urls = load_urls(URLS_FILE)
    if not urls:
        logging.critical(f"{URLS_FILE} 里没有有效的源地址")
        raise SystemExit(1)

    with open(KEYWORDS_FILE, 'r', encoding='utf-8') as f:
        all_patterns = json.load(f)

    protocol_patterns = {category: patterns
                         for category, patterns in all_patterns.items()
                         if category in PROTOCOL_CATEGORIES}
    missing = [c for c in PROTOCOL_CATEGORIES if c not in protocol_patterns]
    if missing:
        logging.critical(f"key.json 缺少以下协议的正则：{', '.join(missing)}")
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
    # 每个源解析出的节点数：0 条意味着源失效，只看「有没有返回内容」是发现不了的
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

    # 解析成统一节点结构；探测放在命名之前，序号才能连续不留洞
    nodes, skipped, valid_links = collect_nodes(final_configs)
    collected = len(nodes)

    if args.skip_health:
        health.ENABLED = False
    nodes, health_summary, latency = await health.check(nodes)
    assign_unique_names(nodes)

    proxies = build_clash_proxies(nodes)
    outbounds_nodes = build_singbox_outbounds(nodes)
    # 先在内存里算完再落盘：熔断触发时不能留下半套文件
    enforce_node_floor(len(proxies), len(extracted_links), previous_stats)

    light_names = {node['name'] for node in select_light_nodes(nodes)}
    fast_names = {node['name'] for node in select_fast_nodes(nodes, latency)}

    for directory in (CLASH_DIR, SINGBOX_DIR):
        os.makedirs(directory, exist_ok=True)
    # 协议目录整体重建，避免已消失的协议留下旧文件
    if os.path.isdir(PROTOCOL_DIR):
        shutil.rmtree(PROTOCOL_DIR)
    os.makedirs(PROTOCOL_DIR, exist_ok=True)

    for category in PROTOCOL_CATEGORIES:
        write_protocol_file(PROTOCOL_DIR, category,
                            final_configs.get(category, set()) & valid_links)
    write_protocol_file(PROTOCOL_DIR, "AllProtocols", valid_links)
    write_base64_subscription(os.path.join(PROTOCOL_DIR, 'AllProtocols.b64.txt'),
                              valid_links)

    header = 'Node-Configs 自动生成，配合 mihomo / Clash.Meta 内核使用'
    write_clash_document(proxies, os.path.join(CLASH_DIR, 'config.yaml'), header)
    dump_yaml({'proxies': proxies}, os.path.join(CLASH_DIR, 'proxies.yaml'),
              header='# Node-Configs 自动生成，可作为 proxy-provider 引用\n')

    light_proxies = filter_subset(proxies, light_names, 'name')
    fast_proxies = filter_subset(proxies, fast_names, 'name')
    write_clash_document(light_proxies, os.path.join(CLASH_DIR, 'light.yaml'),
                         'Node-Configs 自动生成（轻量版：hy2 / tuic / vless-reality）')
    write_clash_document(fast_proxies, os.path.join(CLASH_DIR, 'fast.yaml'),
                         'Node-Configs 自动生成（低延迟版：本次 TCP 握手最快的节点）')

    singbox_full = singbox_document(outbounds_nodes)
    write_json(os.path.join(SINGBOX_DIR, 'config.json'), singbox_full)
    write_json(os.path.join(SINGBOX_DIR, 'outbounds.json'),
               {'outbounds': singbox_full['outbounds']})
    write_json(os.path.join(SINGBOX_DIR, 'light.json'),
               singbox_document(filter_subset(outbounds_nodes, light_names, 'tag')))
    write_json(os.path.join(SINGBOX_DIR, 'fast.json'),
               singbox_document(filter_subset(outbounds_nodes, fast_names, 'tag')))

    splits = write_clash_splits(proxies)
    health.save_status(health_summary, STATUS_FILE)

    regions, type_counts = {}, {}
    for node in nodes:
        regions[node['region']] = regions.get(node['region'], 0) + 1
        type_counts[node['type']] = type_counts.get(node['type'], 0) + 1

    write_json(INDEX_FILE, {
        'updated_at': datetime.now(pytz.timezone('Asia/Shanghai')).strftime('%Y-%m-%d %H:%M:%S'),
        'links': len(valid_links),
        'clash': len(proxies),
        'singbox': len(outbounds_nodes),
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
        'singbox': len(outbounds_nodes),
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
        'singbox': len(outbounds_nodes),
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
                 f"singbox={len(outbounds_nodes)} light={len(light_proxies)} "
                 f"fast={len(fast_proxies)} splits={len(splits)}")
    logging.info(f"Sources: {payload['sources_ok']}/{len(urls)} fetched")
    logging.info("--- Script Finished ---")


def parse_args():
    parser = argparse.ArgumentParser(description='抓取公开节点并生成 Clash / sing-box 配置')
    parser.add_argument('--skip-health', action='store_true',
                        help='跳过 TCP 存活探测（本地调试用；fast 版会为空）')
    return parser.parse_args()


if __name__ == "__main__":
    asyncio.run(main(parse_args()))
