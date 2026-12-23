"""Pre-publish self-check: make sure the generated configs can be loaded by clients.

When mihomo meets an "unrecognized field value" it does not skip that node -- it
refuses to load the whole config, and users see "failed to import". This script
re-verifies every known whole-file failure case before commit and fails CI on any
problem, so broken configs never reach production.

All whitelists come from converters, sharing the same rules as the generator
instead of keeping a second copy -- the two sides used to maintain separate sets,
and changing one while forgetting the other caused "allowed at generation but
rejected by the check" or the reverse.

Usage: python Files/check_config.py [repo-root]
"""

import base64
import glob
import ipaddress
import json
import os
import re
import sys

import yaml

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

from converters import (  # noqa: E402  (imported after sys.path adjustment)
    CLASH_FINGERPRINTS, CLASH_FLOWS, CLASH_NETWORKS, CLASH_SS_CIPHERS,
    HY2_OBFS_TYPES, MASQUE_NETWORKS, SCHEME_TO_CATEGORY, SHORT_ID_RE, SSR_OBFS,
    SSR_PROTOCOLS, SUPPORTED_TYPES, TUIC_CONGESTION, TUIC_UDP_RELAY,
    UUID_DASHED, V2RAY_SECURITY, XHTTP_MODES, base64_byte_len, masque_key_ok,
    parse_uri, ss_key_len_ok,
)
from yaml_utils import RISKY_SCALAR  # noqa: E402

ROOT = (os.path.abspath(sys.argv[1]) if len(sys.argv) > 1
        else os.path.dirname(SCRIPT_DIR))
CLASH_DIR = os.path.join(ROOT, 'configs', 'clash')
SPLIT_DIR = os.path.join(CLASH_DIR, 'split')
PROTOCOL_DIR = os.path.join(ROOT, 'configs', 'protocols')
INDEX_FILE = os.path.join(ROOT, 'configs', 'index.json')

# These fields, if read as int/bool by YAML 1.2, make client deserialization fail.
STRING_FIELDS = {
    'name', 'server', 'uuid', 'password', 'sni', 'servername', 'cipher',
    'method', 'network', 'flow', 'client-fingerprint', 'obfs',
    'obfs-password', 'plugin', 'public-key', 'short-id', 'public_key',
    'short_id', 'fingerprint', 'path', 'host', 'service-name', 'security',
    'mode', 'private-key', 'uri',
}

# File name under protocols/ -> schemes allowed in that file.
# Derived directly from converters' scheme table instead of a second hand-written
# copy, so the two cannot get out of sync.
PROTOCOL_FILES = {
    category: tuple(scheme for scheme, owner in SCHEME_TO_CATEGORY.items()
                    if owner == category)
    for category in set(SCHEME_TO_CATEGORY.values())
}

SCALAR_LINE = re.compile(r'^\s*-?\s*([A-Za-z0-9_-]+):\s+(.+?)\s*$')

errors = []


def fail(message):
    errors.append(message)


def scan_unquoted_scalars(path):
    """Find string fields emitted as bare numbers/booleans."""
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
            fail(f'{os.path.basename(path)}:{number}: value {value!r} of {key} is unquoted '
                 f'and the client will parse it as a number/boolean')


# --------------------------------------------------------------------------
# Clash
# --------------------------------------------------------------------------

def validate_clash_proxy(proxy, where, seen_names):
    ptype = proxy.get('type')
    if ptype not in SUPPORTED_TYPES:
        fail(f'{where}: unknown type {ptype}')
        return
    name = str(proxy.get('name') or '')
    if not name:
        fail(f'{where}: name is empty')
    elif name in seen_names:
        fail(f'{where}: duplicate name')
    seen_names.add(name)

    if not str(proxy.get('server') or '').strip():
        fail(f'{where}: server is empty')
    port = proxy.get('port')
    if not isinstance(port, int) or not 0 < port < 65536:
        fail(f'{where}: invalid port {port!r}')

    if ptype in ('vmess', 'vless'):
        if not UUID_DASHED.match(str(proxy.get('uuid') or '')):
            fail(f'{where}: invalid uuid {proxy.get("uuid")!r}')
    if ptype in ('ss', 'ssr'):
        cipher = str(proxy.get('cipher') or '')
        if cipher not in CLASH_SS_CIPHERS:
            fail(f'{where}: cipher not recognized by the client {cipher!r}')
        if not ss_key_len_ok(cipher, proxy.get('password')):
            fail(f'{where}: wrong key length for {cipher}')
    if ptype in ('ss', 'ssr', 'trojan', 'hysteria2', 'tuic'):
        if not str(proxy.get('password') or ''):
            fail(f'{where}: password is empty')

    network = proxy.get('network')
    if ptype == 'masque':
        # masque's `network` is a transport choice (h3 / h2 / h3-l4proxy), not a V2Ray transport.
        if network is not None and network not in MASQUE_NETWORKS:
            fail(f'{where}: invalid masque network {network!r}')
    elif network is not None and network not in CLASH_NETWORKS:
        fail(f'{where}: invalid network {network!r}')
    if network == 'xhttp':
        opts = proxy.get('xhttp-opts') or {}
        host = opts.get('host')
        if host is not None and not isinstance(host, str):
            fail(f'{where}: xhttp-opts.host must be a string, got {type(host).__name__}')
        mode = opts.get('mode')
        if mode is not None and str(mode) not in XHTTP_MODES:
            fail(f'{where}: xhttp-opts.mode unsupported {mode!r}')
    if network == 'h2':
        opts = proxy.get('h2-opts') or {}
        host = opts.get('host')
        if host is not None and not isinstance(host, list):
            fail(f'{where}: h2-opts.host must be an array, got {type(host).__name__}')

    fingerprint = proxy.get('client-fingerprint')
    if fingerprint and fingerprint not in CLASH_FINGERPRINTS:
        fail(f'{where}: invalid client-fingerprint {fingerprint!r}')
    flow = proxy.get('flow')
    if flow and flow not in CLASH_FLOWS:
        fail(f'{where}: invalid flow {flow!r}')
    if ptype == 'hysteria2':
        obfs = proxy.get('obfs')
        if obfs and obfs not in HY2_OBFS_TYPES:
            fail(f'{where}: hysteria2 obfs only supports salamander, got {obfs!r}')
        if obfs and not proxy.get('obfs-password'):
            fail(f'{where}: hysteria2 obfs enabled but obfs-password is missing')
    reality = proxy.get('reality-opts')
    if reality:
        if base64_byte_len(reality.get('public-key')) != 32:
            fail(f'{where}: invalid reality public-key')
        short_id = reality.get('short-id')
        if short_id is not None and not SHORT_ID_RE.match(str(short_id)):
            fail(f'{where}: invalid reality short-id {short_id!r}')
    if ptype == 'ssr':
        if str(proxy.get('protocol') or 'origin').lower() not in SSR_PROTOCOLS:
            fail(f'{where}: unsupported ssr protocol {proxy.get("protocol")!r}')
        if str(proxy.get('obfs') or 'plain').lower() not in SSR_OBFS:
            fail(f'{where}: unsupported ssr obfs {proxy.get("obfs")!r}')
    if ptype == 'tuic':
        if not UUID_DASHED.match(str(proxy.get('uuid') or '')):
            fail(f'{where}: invalid tuic uuid {proxy.get("uuid")!r}')
        if proxy.get('congestion-controller') not in (None, *TUIC_CONGESTION):
            fail(f'{where}: invalid tuic congestion-controller')
        if proxy.get('udp-relay-mode') not in (None, *TUIC_UDP_RELAY):
            fail(f'{where}: invalid tuic udp-relay-mode')
    if ptype == 'vmess':
        cipher = str(proxy.get('cipher') or 'auto')
        if cipher not in V2RAY_SECURITY:
            fail(f'{where}: invalid vmess cipher {cipher!r}')
    if ptype == 'masque':
        if not masque_key_ok(proxy.get('private-key')):
            fail(f'{where}: invalid masque private-key')
        if not masque_key_ok(proxy.get('public-key')):
            fail(f'{where}: invalid masque public-key')
        local = [proxy.get(field) for field in ('ip', 'ipv6') if proxy.get(field)]
        if not local:
            fail(f'{where}: masque needs ip or ipv6 (local address)')
        for field in ('ip', 'ipv6'):
            value = proxy.get(field)
            if value is None:
                continue
            try:
                ipaddress.ip_address(str(value).split('/')[0])
            except ValueError:
                fail(f'{where}: invalid {field} {value!r}')
        mtu = proxy.get('mtu')
        if mtu is not None and (not isinstance(mtu, int) or not 576 <= mtu <= 65535):
            fail(f'{where}: invalid masque mtu {mtu!r}')
        controller = proxy.get('congestion-controller')
        if controller is not None and controller not in TUIC_CONGESTION:
            fail(f'{where}: invalid masque congestion-controller {controller!r}')
        dns = proxy.get('dns')
        if dns is not None:
            if not isinstance(dns, list):
                fail(f'{where}: masque dns must be a list')
            else:
                for item in dns:
                    try:
                        ipaddress.ip_address(str(item).split('/')[0])
                    except ValueError:
                        fail(f'{where}: invalid masque dns entry {item!r}')


def load_clash(path, label):
    if not os.path.exists(path):
        fail(f'missing {label}')
        return None
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError) as e:
        fail(f'{label}: YAML parse failed {e}')
        return None


def check_clash_file(path, label, require_groups=False):
    """Validate one Clash file; return (node count, set of node names)."""
    config = load_clash(path, label)
    if config is None:
        return 0, set()

    proxies = config.get('proxies')
    if not isinstance(proxies, list):
        fail(f'{label}: proxies is not a list')
        return 0, set()

    names = set()
    for index, proxy in enumerate(proxies):
        if not isinstance(proxy, dict):
            fail(f'{label}#{index}: not an object')
            continue
        validate_clash_proxy(proxy, f'{label}#{index} {proxy.get("name")}', names)

    scan_unquoted_scalars(path)

    if require_groups:
        group_names = {g.get('name') for g in config.get('proxy-groups') or []}
        # Nodes referenced by groups must actually exist, or mihomo reports "proxy not found".
        for group in config.get('proxy-groups') or []:
            for target in group.get('proxies') or []:
                if target in names or target in ('DIRECT', 'REJECT'):
                    continue
                if target in group_names:
                    continue
                fail(f"{label} proxy-group {group.get('name')}: references a nonexistent node {target!r}")
        rules = config.get('rules') or []
        if not rules:
            fail(f'{label}: missing rules')
        # The proxy group targeted by MATCH must exist, or the whole config is rejected.
        for rule in rules:
            if isinstance(rule, str) and rule.startswith('MATCH,'):
                target = rule.split(',', 1)[1].strip()
                if target not in group_names and target != 'DIRECT':
                    fail(f'{label}: MATCH points to a nonexistent proxy group {target!r}')
    return len(proxies), names


def check_clash():
    count, names = check_clash_file(os.path.join(CLASH_DIR, 'config.yaml'),
                                    'config.yaml', require_groups=True)
    for name in ('light.yaml', 'fast.yaml'):
        sub_count, sub_names = check_clash_file(os.path.join(CLASH_DIR, name),
                                                name, require_groups=True)
        if sub_count and count and not sub_names <= names:
            fail(f'{name}: contains {len(sub_names - names)} nodes not in config.yaml')
        if sub_count > count:
            fail(f'{name} has {sub_count} nodes, more than the full config ({count})')

    provider = os.path.join(CLASH_DIR, 'proxies.yaml')
    if os.path.exists(provider):
        provider_count, _ = check_clash_file(provider, 'proxies.yaml')
        if provider_count != count:
            fail('proxies.yaml and config.yaml have different node counts')

    # Splits: each file contains only proxies, and every node entry must pass the whitelist too.
    for path in sorted(glob.glob(os.path.join(SPLIT_DIR, '*.yaml'))):
        check_clash_file(path, f'split/{os.path.basename(path)}')
    return count


# --------------------------------------------------------------------------
# Protocol text files and index
# --------------------------------------------------------------------------

def check_protocol_files():
    all_path = os.path.join(PROTOCOL_DIR, 'AllProtocols.txt')
    if not os.path.exists(all_path):
        fail('missing AllProtocols.txt')
        return
    with open(all_path, 'r', encoding='utf-8') as f:
        all_links = {line.strip() for line in f if line.strip()}

    for link in sorted(all_links):
        if parse_uri(link) is None:
            fail(f'AllProtocols.txt contains an unparseable link: {link[:60]}')

    for name, schemes in PROTOCOL_FILES.items():
        path = os.path.join(PROTOCOL_DIR, f'{name}.txt')
        if not os.path.exists(path):
            continue
        with open(path, 'r', encoding='utf-8') as f:
            links = {line.strip() for line in f if line.strip()}
        if not links <= all_links:
            fail(f'{name}.txt: contains {len(links - all_links)} links not in AllProtocols.txt')
        for link in sorted(links):
            scheme = link.split('://', 1)[0].lower()
            if scheme not in schemes:
                fail(f'{name}.txt: link scheme mismatch ({scheme}): {link[:60]}')

    b64_path = os.path.join(PROTOCOL_DIR, 'AllProtocols.b64.txt')
    if os.path.exists(b64_path):
        with open(b64_path, 'r', encoding='utf-8') as f:
            raw = ''.join(f.read().split())
        try:
            decoded = base64.b64decode(raw, validate=True).decode('utf-8')
        except (ValueError, UnicodeDecodeError) as e:
            fail(f'AllProtocols.b64.txt cannot be decoded: {e}')
        else:
            if {line.strip() for line in decoded.splitlines() if line.strip()} != all_links:
                fail('AllProtocols.b64.txt content differs from AllProtocols.txt')


def check_index(clash_count):
    if not os.path.exists(INDEX_FILE):
        fail('missing configs/index.json')
        return
    try:
        with open(INDEX_FILE, 'r', encoding='utf-8') as f:
            index = json.load(f)
    except (OSError, ValueError) as e:
        fail(f'failed to parse index.json: {e}')
        return
    if index.get('clash') != clash_count:
        fail(f"index.json: clash={index.get('clash')} does not match config.yaml ({clash_count})")


# --------------------------------------------------------------------------
# WARP MASQUE standalone folder (own subscription, not part of configs/)
# --------------------------------------------------------------------------

def check_warp_masque():
    """Validate the separate warp-masque/ folder; return its node count (0 if absent)."""
    masque_dir = os.path.join(ROOT, 'warp-masque')
    config_path = os.path.join(masque_dir, 'config.yaml')
    if not os.path.exists(config_path):
        return 0

    count, _ = check_clash_file(config_path, 'warp-masque/config.yaml',
                               require_groups=True)
    config = load_clash(config_path, 'warp-masque/config.yaml') or {}
    for proxy in config.get('proxies') or []:
        if isinstance(proxy, dict) and proxy.get('type') != 'masque':
            fail(f'warp-masque/config.yaml: non-masque node {proxy.get("name")!r} '
                 f'type={proxy.get("type")!r}')

    provider = os.path.join(masque_dir, 'proxies.yaml')
    if os.path.exists(provider):
        provider_count, _ = check_clash_file(provider, 'warp-masque/proxies.yaml')
        if provider_count != count:
            fail('warp-masque/proxies.yaml and config.yaml have different node counts')

    split_paths = sorted(glob.glob(os.path.join(masque_dir, 'split', '*.yaml')))
    split_count = 0
    for path in split_paths:
        sub_count, _ = check_clash_file(
            path, f'warp-masque/split/{os.path.basename(path)}')
        split_count += sub_count
    if split_paths and split_count != count:
        fail(f'warp-masque/split/: covers {split_count} nodes, expected {count}')

    links_path = os.path.join(masque_dir, 'Masque.txt')
    if not os.path.exists(links_path):
        fail('missing warp-masque/Masque.txt')
    else:
        with open(links_path, 'r', encoding='utf-8') as f:
            links = {line.strip() for line in f if line.strip()}
        for link in sorted(links):
            if not link.startswith('masque://') or parse_uri(link) is None:
                fail(f'warp-masque/Masque.txt contains an invalid masque link: {link[:60]}')
        if len(links) != count:
            fail(f'warp-masque/Masque.txt: {len(links)} links, expected {count}')

    index_path = os.path.join(masque_dir, 'index.json')
    if not os.path.exists(index_path):
        fail('missing warp-masque/index.json')
    else:
        try:
            with open(index_path, 'r', encoding='utf-8') as f:
                index = json.load(f)
        except (OSError, ValueError) as e:
            fail(f'failed to parse warp-masque/index.json: {e}')
        else:
            if index.get('nodes') != count:
                fail(f"warp-masque/index.json: nodes={index.get('nodes')} "
                     f'does not match config.yaml ({count})')
            if index.get('splits') != len(split_paths):
                fail(f"warp-masque/index.json: splits={index.get('splits')} "
                     f'does not match split/ ({len(split_paths)})')
    return count


def main():
    clash_count = check_clash()
    check_protocol_files()
    check_index(clash_count)
    masque_count = check_warp_masque()

    if errors:
        print(f'Config validation failed with {len(errors)} error(s):')
        for message in errors[:40]:
            print('  -', message)
        if len(errors) > 40:
            print(f'  ... and {len(errors) - 40} more')
        return 1

    summary = f'Config validation passed: {clash_count} Clash nodes'
    if masque_count:
        summary += f', {masque_count} WARP MASQUE nodes (warp-masque/)'
    print(summary)
    return 0


if __name__ == '__main__':
    sys.exit(main())