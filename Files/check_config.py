"""发布前自检：确认生成的配置能被客户端加载。

mihomo 与 sing-box 遇到「不认识的字段值」时不会跳过该节点，而是拒绝加载整份
配置，用户看到的就是「无法导入」。这个脚本在提交前把所有已知会触发整体失败
的情况再验一遍，有问题直接让 CI 变红，避免坏配置被推到线上。

白名单一律从 converters 取，判定规则与生成端共用，不再各写一份 —— 之前两边
各维护一套，改了一处忘另一处就会出现「生成时放行、自检时报错」或反向漏检。

用法：python Files/check_config.py [仓库根目录]
"""

import base64
import glob
import json
import os
import re
import sys

import yaml

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

from converters import (  # noqa: E402  (需要在 sys.path 调整之后导入)
    CLASH_FINGERPRINTS, CLASH_FLOWS, CLASH_NETWORKS, CLASH_SS_CIPHERS,
    HY2_OBFS_TYPES, SHORT_ID_RE, SINGBOX_FLOWS, SINGBOX_OUTBOUND_TYPES,
    SINGBOX_SS_CIPHERS, SINGBOX_SS_PLUGINS, SINGBOX_TRANSPORTS, SSR_OBFS,
    SSR_PROTOCOLS, SUPPORTED_TYPES, TUIC_CONGESTION, TUIC_UDP_RELAY,
    UUID_DASHED, V2RAY_SECURITY, XHTTP_MODES, base64_byte_len, parse_uri,
    ss_key_len_ok,
)
from yaml_utils import RISKY_SCALAR  # noqa: E402

ROOT = (os.path.abspath(sys.argv[1]) if len(sys.argv) > 1
        else os.path.dirname(SCRIPT_DIR))
CLASH_DIR = os.path.join(ROOT, 'configs', 'clash')
SPLIT_DIR = os.path.join(CLASH_DIR, 'split')
SINGBOX_DIR = os.path.join(ROOT, 'configs', 'singbox')
PROTOCOL_DIR = os.path.join(ROOT, 'configs', 'protocols')
INDEX_FILE = os.path.join(ROOT, 'configs', 'index.json')

# 这些字段在 YAML 1.2 里被读成 int/bool 后，客户端反序列化会直接失败
STRING_FIELDS = {
    'name', 'server', 'uuid', 'password', 'sni', 'servername', 'cipher',
    'method', 'network', 'flow', 'client-fingerprint', 'obfs',
    'obfs-password', 'plugin', 'public-key', 'short-id', 'public_key',
    'short_id', 'fingerprint', 'path', 'host', 'service-name', 'security',
    'mode',
}

# protocols/ 下的文件名 -> 该文件允许出现的 scheme
PROTOCOL_FILES = {
    'Vmess': ('vmess',),
    'Vless': ('vless',),
    'Trojan': ('trojan',),
    'ShadowSocks': ('ss', 'shadowsocks'),
    'ShadowSocksR': ('ssr',),
    'Tuic': ('tuic', 'tuic5'),
    'Hysteria2': ('hy2', 'hysteria2'),
}

SCALAR_LINE = re.compile(r'^\s*-?\s*([A-Za-z0-9_-]+):\s+(.+?)\s*$')

errors = []


def fail(message):
    errors.append(message)


def scan_unquoted_scalars(path):
    """找出被输出成裸数字/布尔的字符串字段。"""
    try:
        with open(path, 'r', encoding='utf-8') as f:
            lines = f.readlines()
    except OSError:
        return
    for number, line in enumerate(lines, 1):
        match = SCALAR_LINE.match(line)
        if not match:
            continue
        key, value = match.group(1), match.group(2)
        if key not in STRING_FIELDS:
            continue
        if value.startswith(('"', "'", '[', '{', '&', '*', '|', '>')):
            continue
        if RISKY_SCALAR.match(value):
            fail(f'{os.path.basename(path)}:{number}: {key} 的值 {value!r} '
                 f'未加引号，客户端会当成数字/布尔解析')


# --------------------------------------------------------------------------
# Clash
# --------------------------------------------------------------------------

def validate_clash_proxy(proxy, where, seen_names):
    ptype = proxy.get('type')
    if ptype not in SUPPORTED_TYPES:
        fail(f'{where}: 未知类型 {ptype}')
        return
    name = str(proxy.get('name') or '')
    if not name:
        fail(f'{where}: name 为空')
    elif name in seen_names:
        fail(f'{where}: name 重复')
    seen_names.add(name)

    if not str(proxy.get('server') or '').strip():
        fail(f'{where}: server 为空')
    port = proxy.get('port')
    if not isinstance(port, int) or not 0 < port < 65536:
        fail(f'{where}: port 非法 {port!r}')

    if ptype in ('vmess', 'vless'):
        if not UUID_DASHED.match(str(proxy.get('uuid') or '')):
            fail(f'{where}: uuid 非法 {proxy.get("uuid")!r}')
    if ptype in ('ss', 'ssr'):
        cipher = str(proxy.get('cipher') or '')
        if cipher not in CLASH_SS_CIPHERS:
            fail(f'{where}: cipher 客户端不认识 {cipher!r}')
        if not ss_key_len_ok(cipher, proxy.get('password')):
            fail(f'{where}: {cipher} 密钥长度不对')
    if ptype in ('ss', 'ssr', 'trojan', 'hysteria2', 'tuic'):
        if not str(proxy.get('password') or ''):
            fail(f'{where}: password 为空')

    network = proxy.get('network')
    if network is not None and network not in CLASH_NETWORKS:
        fail(f'{where}: network 非法 {network!r}')
    if network == 'xhttp':
        opts = proxy.get('xhttp-opts') or {}
        host = opts.get('host')
        if host is not None and not isinstance(host, str):
            fail(f'{where}: xhttp-opts.host 必须是字符串，实际 {type(host).__name__}')
        mode = opts.get('mode')
        if mode is not None and str(mode) not in XHTTP_MODES:
            fail(f'{where}: xhttp-opts.mode 不受支持 {mode!r}')
    if network == 'h2':
        opts = proxy.get('h2-opts') or {}
        host = opts.get('host')
        if host is not None and not isinstance(host, list):
            fail(f'{where}: h2-opts.host 必须是数组，实际 {type(host).__name__}')

    fingerprint = proxy.get('client-fingerprint')
    if fingerprint and fingerprint not in CLASH_FINGERPRINTS:
        fail(f'{where}: client-fingerprint 非法 {fingerprint!r}')
    flow = proxy.get('flow')
    if flow and flow not in CLASH_FLOWS:
        fail(f'{where}: flow 非法 {flow!r}')
    if ptype == 'hysteria2':
        obfs = proxy.get('obfs')
        if obfs and obfs not in HY2_OBFS_TYPES:
            fail(f'{where}: hysteria2 obfs 只支持 salamander，实际 {obfs!r}')
        if obfs and not proxy.get('obfs-password'):
            fail(f'{where}: hysteria2 启用 obfs 但缺少 obfs-password')
    reality = proxy.get('reality-opts')
    if reality:
        if base64_byte_len(reality.get('public-key')) != 32:
            fail(f'{where}: reality public-key 非法')
        short_id = reality.get('short-id')
        if short_id is not None and not SHORT_ID_RE.match(str(short_id)):
            fail(f'{where}: reality short-id 非法 {short_id!r}')
    if ptype == 'ssr':
        if str(proxy.get('protocol') or 'origin').lower() not in SSR_PROTOCOLS:
            fail(f'{where}: ssr protocol 不受支持 {proxy.get("protocol")!r}')
        if str(proxy.get('obfs') or 'plain').lower() not in SSR_OBFS:
            fail(f'{where}: ssr obfs 不受支持 {proxy.get("obfs")!r}')
    if ptype == 'tuic':
        if proxy.get('congestion-controller') not in (None, *TUIC_CONGESTION):
            fail(f'{where}: tuic congestion-controller 非法')
        if proxy.get('udp-relay-mode') not in (None, *TUIC_UDP_RELAY):
            fail(f'{where}: tuic udp-relay-mode 非法')
    if ptype == 'vmess':
        cipher = str(proxy.get('cipher') or 'auto')
        if cipher not in V2RAY_SECURITY:
            fail(f'{where}: vmess cipher 非法 {cipher!r}')


def load_clash(path, label):
    if not os.path.exists(path):
        fail(f'缺少 {label}')
        return None
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError) as e:
        fail(f'{label}: YAML 解析失败 {e}')
        return None


def check_clash_file(path, label, require_groups=False):
    """校验一份 Clash 文件，返回 (节点数, 节点名集合)。"""
    config = load_clash(path, label)
    if config is None:
        return 0, set()

    proxies = config.get('proxies')
    if not isinstance(proxies, list):
        fail(f'{label}: proxies 不是列表')
        return 0, set()

    names = set()
    for index, proxy in enumerate(proxies):
        if not isinstance(proxy, dict):
            fail(f'{label}#{index}: 不是对象')
            continue
        validate_clash_proxy(proxy, f'{label}#{index} {proxy.get("name")}', names)

    scan_unquoted_scalars(path)

    if require_groups:
        group_names = {g.get('name') for g in config.get('proxy-groups') or []}
        # 分组引用的节点必须真实存在，否则 mihomo 报 "proxy not found"
        for group in config.get('proxy-groups') or []:
            for target in group.get('proxies') or []:
                if target in names or target in ('DIRECT', 'REJECT'):
                    continue
                if target in group_names:
                    continue
                fail(f"{label} proxy-group {group.get('name')}: 引用了不存在的节点 {target!r}")
        rules = config.get('rules') or []
        if not rules:
            fail(f'{label}: 缺少 rules')
        # MATCH 指向的策略组必须存在，否则整份配置拒绝加载
        for rule in rules:
            if isinstance(rule, str) and rule.startswith('MATCH,'):
                target = rule.split(',', 1)[1].strip()
                if target not in group_names and target != 'DIRECT':
                    fail(f'{label}: MATCH 指向不存在的策略组 {target!r}')
    return len(proxies), names


def check_clash():
    count, names = check_clash_file(os.path.join(CLASH_DIR, 'config.yaml'),
                                    'config.yaml', require_groups=True)
    for name in ('light.yaml', 'fast.yaml'):
        sub_count, sub_names = check_clash_file(os.path.join(CLASH_DIR, name),
                                                name, require_groups=True)
        if sub_count and count and not sub_names <= names:
            fail(f'{name}: 含 {len(sub_names - names)} 个不在 config.yaml 里的节点')
        if sub_count > count:
            fail(f'{name} 的节点数 {sub_count} 大于完整配置 {count}')

    provider = os.path.join(CLASH_DIR, 'proxies.yaml')
    if os.path.exists(provider):
        provider_count, _ = check_clash_file(provider, 'proxies.yaml')
        if provider_count != count:
            fail('proxies.yaml 与 config.yaml 的节点数不一致')

    # 分片：每个文件只含 proxies，节点条目同样要过白名单
    for path in sorted(glob.glob(os.path.join(SPLIT_DIR, '*.yaml'))):
        check_clash_file(path, f'split/{os.path.basename(path)}')
    return count


# --------------------------------------------------------------------------
# sing-box
# --------------------------------------------------------------------------

def validate_singbox_outbound(outbound, where):
    otype = outbound.get('type')
    if otype not in SINGBOX_OUTBOUND_TYPES:
        fail(f'{where}: 类型不受支持 {otype!r}')
        return

    if not str(outbound.get('server') or '').strip():
        fail(f'{where}: server 为空')
    port = outbound.get('server_port')
    if not isinstance(port, int) or not 0 < port < 65536:
        fail(f'{where}: server_port 非法 {port!r}')

    if otype in ('vmess', 'vless'):
        if not UUID_DASHED.match(str(outbound.get('uuid') or '')):
            fail(f'{where}: uuid 非法 {outbound.get("uuid")!r}')
    if otype == 'shadowsocks':
        method = str(outbound.get('method') or '')
        if method not in SINGBOX_SS_CIPHERS:
            fail(f'{where}: method 不受支持 {method!r}')
        if not ss_key_len_ok(method, outbound.get('password')):
            fail(f'{where}: {method} 密钥长度不对')
        plugin = str(outbound.get('plugin') or '')
        if plugin not in SINGBOX_SS_PLUGINS:
            fail(f'{where}: plugin 不受支持 {plugin!r}')
    if otype in ('shadowsocks', 'trojan', 'hysteria2', 'tuic'):
        if not str(outbound.get('password') or ''):
            fail(f'{where}: password 为空')
    if otype == 'tuic' and not UUID_DASHED.match(str(outbound.get('uuid') or '')):
        fail(f'{where}: tuic uuid 非法 {outbound.get("uuid")!r}')

    flow = outbound.get('flow')
    if flow and flow not in SINGBOX_FLOWS:
        fail(f'{where}: flow 非法 {flow!r}')

    transport = outbound.get('transport') or {}
    if transport and transport.get('type') not in SINGBOX_TRANSPORTS:
        fail(f'{where}: transport 不受支持 {transport.get("type")!r}')

    tls = outbound.get('tls') or {}
    if isinstance(tls, dict) and tls:
        utls = tls.get('utls') or {}
        fingerprint = utls.get('fingerprint')
        if fingerprint and fingerprint not in CLASH_FINGERPRINTS:
            fail(f'{where}: utls fingerprint 非法 {fingerprint!r}')
        reality = tls.get('reality') or {}
        if reality:
            if base64_byte_len(reality.get('public_key')) != 32:
                fail(f'{where}: reality public_key 非法')
            if not utls.get('enabled'):
                fail(f'{where}: REALITY 必须启用 uTLS，否则 sing-box 拒绝加载')
            short_id = reality.get('short_id')
            if short_id is not None and not SHORT_ID_RE.match(str(short_id)):
                fail(f'{where}: reality short_id 非法 {short_id!r}')

    obfs = outbound.get('obfs') or {}
    if obfs:
        if obfs.get('type') not in HY2_OBFS_TYPES:
            fail(f'{where}: obfs 只支持 salamander，实际 {obfs.get("type")!r}')
        if not str(obfs.get('password') or ''):
            fail(f'{where}: obfs 缺少 password')


def check_singbox_file(path, label, require_route=False):
    """校验一份 sing-box 文件，返回 (节点数, tag 集合)。"""
    if not os.path.exists(path):
        fail(f'缺少 {label}')
        return 0, set()
    try:
        with open(path, 'r', encoding='utf-8') as f:
            config = json.load(f)
    except (OSError, ValueError) as e:
        fail(f'{label}: JSON 解析失败 {e}')
        return 0, set()

    outbounds = config.get('outbounds') or []
    tags = set()
    node_tags = set()

    for index, outbound in enumerate(outbounds):
        otype = outbound.get('type')
        tag = str(outbound.get('tag') or '')
        where = f'{label}#{index} {tag}'
        if not tag:
            fail(f'{where}: tag 为空')
            continue
        if tag in tags:
            fail(f'{where}: tag 重复')
        tags.add(tag)

        if otype in ('selector', 'urltest', 'direct', 'block'):
            continue
        if otype not in SINGBOX_OUTBOUND_TYPES:
            fail(f'{where}: 类型不受支持 {otype!r}')
            continue
        node_tags.add(tag)
        transport = outbound.get('transport')
        if isinstance(transport, dict) and transport.get('type') == 'xhttp':
            fail(f'{where}: sing-box 不支持 xhttp 传输层')
        validate_singbox_outbound(outbound, where)

    for outbound in outbounds:
        if outbound.get('type') in ('selector', 'urltest'):
            for target in outbound.get('outbounds') or []:
                if target not in tags:
                    fail(f"{label} outbound {outbound.get('tag')}: "
                         f"引用了不存在的 tag {target!r}")

    if require_route:
        route = config.get('route') or {}
        final = route.get('final')
        if not final:
            fail(f'{label}: 缺少 route.final')
        elif final not in tags:
            fail(f'{label} route.final 指向不存在的 tag {final!r}')
    return len(node_tags), node_tags


def check_singbox():
    count, tags = check_singbox_file(os.path.join(SINGBOX_DIR, 'config.json'),
                                     'config.json', require_route=True)
    for name in ('light.json', 'fast.json'):
        sub_count, sub_tags = check_singbox_file(os.path.join(SINGBOX_DIR, name),
                                                 name, require_route=True)
        if sub_count and count and not sub_tags <= tags:
            fail(f'{name}: 含 {len(sub_tags - tags)} 个不在 config.json 里的节点')
        if sub_count > count:
            fail(f'{name} 的节点数 {sub_count} 大于完整配置 {count}')

    provider = os.path.join(SINGBOX_DIR, 'outbounds.json')
    if os.path.exists(provider):
        check_singbox_file(provider, 'outbounds.json')
    return count


# --------------------------------------------------------------------------
# 协议文本与索引
# --------------------------------------------------------------------------

def check_protocol_files():
    all_path = os.path.join(PROTOCOL_DIR, 'AllProtocols.txt')
    if not os.path.exists(all_path):
        fail('缺少 AllProtocols.txt')
        return
    with open(all_path, 'r', encoding='utf-8') as f:
        all_links = {line.strip() for line in f if line.strip()}

    for link in sorted(all_links):
        if parse_uri(link) is None:
            fail(f'AllProtocols.txt 里有无法解析的链接：{link[:60]}')

    for name, schemes in PROTOCOL_FILES.items():
        path = os.path.join(PROTOCOL_DIR, f'{name}.txt')
        if not os.path.exists(path):
            continue
        with open(path, 'r', encoding='utf-8') as f:
            links = {line.strip() for line in f if line.strip()}
        if not links <= all_links:
            fail(f'{name}.txt: 含 {len(links - all_links)} 条不在 AllProtocols.txt 里的链接')
        for link in sorted(links):
            scheme = link.split('://', 1)[0].lower()
            if scheme not in schemes:
                fail(f'{name}.txt: 链接 scheme 不符（{scheme}）：{link[:60]}')

    b64_path = os.path.join(PROTOCOL_DIR, 'AllProtocols.b64.txt')
    if os.path.exists(b64_path):
        with open(b64_path, 'r', encoding='utf-8') as f:
            raw = ''.join(f.read().split())
        try:
            decoded = base64.b64decode(raw, validate=True).decode('utf-8')
        except (ValueError, UnicodeDecodeError) as e:
            fail(f'AllProtocols.b64.txt 无法解码：{e}')
        else:
            if {line.strip() for line in decoded.splitlines() if line.strip()} != all_links:
                fail('AllProtocols.b64.txt 与 AllProtocols.txt 内容不一致')


def check_index(clash_count, singbox_count):
    if not os.path.exists(INDEX_FILE):
        fail('缺少 configs/index.json')
        return
    try:
        with open(INDEX_FILE, 'r', encoding='utf-8') as f:
            index = json.load(f)
    except (OSError, ValueError) as e:
        fail(f'index.json 解析失败 {e}')
        return
    if index.get('clash') != clash_count:
        fail(f"index.json: clash={index.get('clash')} 与 config.yaml({clash_count}) 不一致")
    if index.get('singbox') != singbox_count:
        fail(f"index.json: singbox={index.get('singbox')} 与 config.json({singbox_count}) 不一致")


def main():
    clash_count = check_clash()
    singbox_count = check_singbox()
    check_protocol_files()
    check_index(clash_count, singbox_count)

    if errors:
        print(f'配置校验失败，共 {len(errors)} 处：')
        for message in errors[:40]:
            print('  -', message)
        if len(errors) > 40:
            print(f'  ... 另有 {len(errors) - 40} 处')
        return 1

    print(f'配置校验通过：clash {clash_count} 个节点，sing-box {singbox_count} 个节点')
    return 0


if __name__ == '__main__':
    sys.exit(main())
