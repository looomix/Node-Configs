"""Convert share links (vmess/vless/trojan/ss/ssr/hysteria2/tuic/masque) into Clash configs.

Pure functions only, no network access. Links that cannot be parsed return None
and are counted as dropped by the caller.
"""

import base64
import ipaddress
import json
import re
from urllib.parse import parse_qs, quote, unquote, urlsplit

# Shadowsocks ciphers that clients actually recognize.
#
# These must match the client's enum verbatim: when a name is wrong, mihomo does
# not "skip that node" -- it errors out while **parsing the config** and rejects
# the whole file, which users see as "failed to import". A typical example is
# chacha20-poly1305, which mihomo does not know; the official name is
# chacha20-ietf-poly1305 (both spellings are common in providers/subscriptions).
CLASH_SS_CIPHERS = frozenset({
    'aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm',
    'aes-128-cfb', 'aes-192-cfb', 'aes-256-cfb',
    'aes-128-ctr', 'aes-192-ctr', 'aes-256-ctr',
    'rc4-md5', 'chacha20', 'chacha20-ietf', 'xchacha20',
    'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305',
    '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm',
    '2022-blake3-chacha20-poly1305',
    'none',
})

# Spellings that are aliases/legacy names between clients, normalized to canonical names.
SS_CIPHER_ALIASES = {
    'chacha20-poly1305': 'chacha20-ietf-poly1305',
    'chacha20-poly1305-ietf': 'chacha20-ietf-poly1305',
    'aead-chacha20-poly1305': 'chacha20-ietf-poly1305',
    'xchacha20-poly1305': 'xchacha20-ietf-poly1305',
    'xchacha20-poly1305-ietf': 'xchacha20-ietf-poly1305',
    'aes-128-gcm-2022': '2022-blake3-aes-128-gcm',
    'aes-256-gcm-2022': '2022-blake3-aes-256-gcm',
    'plain': 'none',
    'dummy': 'none',
}

SUPPORTED_TYPES = ('vmess', 'vless', 'trojan', 'ss', 'ssr', 'hysteria2', 'tuic', 'masque')

# scheme -> extraction category. Both the scraper (scrip) and the validator
# (check_config) rely on this single table, so the two sides cannot drift into
# "scraped but fails validation" or vice versa.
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

# mihomo transport whitelist. Xray's naming differs from mihomo's in places
# (raw / gun / splithttp ...); on an unknown value mihomo fails to load the whole
# config with "unsupported network", so normalize first and then filter by whitelist.
#
# `xhttp` has been supported since mihomo v1.19 (verified with v1.19.34) and is
# currently the largest recoverable source: hundreds of vless nodes from upstream
# sources use xhttp/splithttp transport and were previously dropped wholesale.
CLASH_NETWORKS = frozenset({'tcp', 'ws', 'grpc', 'h2', 'httpupgrade', 'xhttp'})

# xhttp's mode is an enum matched verbatim by mihomo (case-sensitive; Auto/AUTO
# fail with `xhttp mode AUTO is not implemented yet`), and only these four work.
XHTTP_MODES = frozenset({'auto', 'packet-up', 'stream-one', 'stream-up'})

NETWORK_ALIASES = {
    'raw': 'tcp',
    'none': 'tcp',
    'http': 'h2',
    'websocket': 'ws',
    'gun': 'grpc',
    'splithttp': 'xhttp',
}


def normalize_network(value, default='tcp'):
    """Collapse each core's transport spelling into one unified name."""
    text = str(value or '').strip().lower()
    if not text:
        return default
    return NETWORK_ALIASES.get(text, text)


# uTLS fingerprint whitelist
CLASH_FINGERPRINTS = ('chrome', 'firefox', 'safari', 'ios', 'android',
                      'edge', '360', 'qq', 'random', 'randomized')

CLASH_FLOWS = frozenset({'xtls-rprx-vision', 'xtls-rprx-vision-udp443'})
HY2_OBFS_TYPES = frozenset({'salamander'})
TUIC_CONGESTION = frozenset({'cubic', 'new_reno', 'bbr'})
TUIC_UDP_RELAY = frozenset({'native', 'quic'})

# WARP MASQUE (Cloudflare's CONNECT-IP tunnel over HTTP/3). mihomo parses
# `type: masque` since v1.19.20 (h2: 1.19.24+, h3-l4proxy: 1.19.28+), and like
# every other protocol an unknown field value makes it reject the whole config
# instead of skipping one node. The field whitelist mirrors mihomo's
# outbound.MasqueOption (`proxy:"..."` tags).
MASQUE_NETWORKS = frozenset({'h3', 'h2', 'h3-l4proxy'})

# SSR's protocol / obfs values likewise fail the whole config when unrecognized.
# The two lists below were tested one by one against mihomo v1.19.34 (auth_chain_c,
# verify_sha1, tls_ticket, etc. are all reported as unsupported).
SSR_PROTOCOLS = frozenset({
    'origin', 'auth_sha1_v4', 'auth_aes128_md5', 'auth_aes128_sha1',
    'auth_chain_a', 'auth_chain_b',
})
SSR_OBFS = frozenset({
    'plain', 'http_simple', 'http_post', 'random_head',
    'tls1.2_ticket_auth', 'tls1.2_ticket_fastauth',
})
V2RAY_SECURITY = frozenset({
    'auto', 'none', 'zero', 'aes-128-gcm', 'chacha20-poly1305', 'aes-128-ctr',
})

UUID_DASHED = re.compile(
    r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-'
    r'[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_UUID_BARE = re.compile(r'^[0-9a-fA-F]{32}$')

# Plugin name normalization: clients and providers spell them differently.
SS_PLUGIN_ALIASES = {
    'obfs': 'obfs-local',
    'obfs-local': 'obfs-local',
    'simple-obfs': 'obfs-local',
    'v2ray-plugin': 'v2ray-plugin',
    'shadow-tls': 'shadow-tls',
}


def _b64decode(data):
    if not data:
        return ''
    data = re.sub(r'\s+', '', data)
    data = data.replace('-', '+').replace('_', '/')
    data += '=' * (-len(data) % 4)
    try:
        return base64.b64decode(data, validate=False).decode('utf-8', 'ignore')
    except Exception:
        return ''


def _as_int(value, default=0):
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return number if 0 < number < 65536 else default


def _first(mapping, *keys, default=''):
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, list):
            value = value[0] if value else ''
        if value:
            return str(value).strip()
    return default


def _alpn_list(value):
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if isinstance(value, str) and value.strip():
        return [v.strip() for v in value.split(',') if v.strip()]
    return []


def _truthy(value):
    return str(value).strip().lower() in ('1', 'true', 'yes', 'on')


def normalize_ss_method(method):
    """Collapse the different spellings of ciphers into the canonical client name."""
    method = str(method or '').strip().lower()
    return SS_CIPHER_ALIASES.get(method, method)


def normalize_uuid(value):
    """Validate and normalize a UUID; return an empty string if it is not valid.

    mihomo calls `uuid.FromString` when parsing vmess/vless and errors out on a
    bad format -- again "one node breaks the whole config" -- so it must be
    stopped at the parsing stage.
    """
    text = str(value or '').strip().lower()
    if UUID_DASHED.match(text):
        return text
    if _UUID_BARE.match(text):
        return (f'{text[0:8]}-{text[8:12]}-{text[12:16]}-'
                f'{text[16:20]}-{text[20:32]}')
    return ''


# REALITY's short-id must be an even number of hex digits (0-8 bytes)
SHORT_ID_RE = re.compile(r'^(?:[0-9a-fA-F]{2}){0,8}$')


def normalize_short_id(value):
    """REALITY's short-id must be an even number of hex digits; a bad value fails the whole config in mihomo."""
    text = str(value or '').strip()
    return text.lower() if SHORT_ID_RE.match(text) else ''


def normalize_fingerprint(value):
    """Map various fingerprint spellings to names uTLS recognizes; return '' if unknown."""
    text = str(value or '').strip().lower()
    if not text:
        return ''
    if text in CLASH_FINGERPRINTS:
        return text
    # Spellings like hello<browser>_<version> are common in sources; take the browser name inside.
    for name in sorted(CLASH_FINGERPRINTS, key=len, reverse=True):
        if name in text:
            return name
    return ''


def base64_byte_len(value):
    text = re.sub(r'\s+', '', str(value or ''))
    if not text:
        return -1
    text = text.replace('-', '+').replace('_', '/')
    text += '=' * (-len(text) % 4)
    try:
        return len(base64.b64decode(text, validate=True))
    except Exception:
        return -1


def ss_key_len_ok(method, password):
    """The 2022-blake3 family has a hard key-length requirement; clients refuse to start if it is wrong."""
    if not method.startswith('2022-blake3'):
        return True
    need = 16 if 'aes-128' in method else 32
    return base64_byte_len(password) == need


def masque_key_ok(value):
    """MASQUE keys are base64 DER (SEC1 EC private key / SPKI public key); a bad key fails the whole config."""
    text = str(value or '').strip()
    if not text:
        return False
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        return False
    return len(raw) >= 60 and raw[0] == 0x30


def _ip_ok(value):
    text = str(value or '').strip().split('/')[0]
    if not text:
        return False
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _name_from_fragment(fragment):
    return unquote(fragment or '').strip()


def _query_dict(parts):
    return {k: v[0] for k, v in parse_qs(parts.query).items()}


def _base_node(node_type, name, server, port):
    if not server or not port:
        return None
    return {'type': node_type, 'name': name, 'server': server, 'port': port,
            'tls': False, 'network': 'tcp', 'insecure': False}


# --------------------------------------------------------------------------
# Per-protocol parsing
# --------------------------------------------------------------------------

def _parse_vmess(uri):
    body = uri[len('vmess://'):]
    fragment = ''
    if '#' in body:
        body, fragment = body.split('#', 1)
    raw = _b64decode(body)
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    server = str(data.get('add') or '').strip().strip('[]')
    port = _as_int(data.get('port'))
    node = _base_node('vmess', str(data.get('ps') or _name_from_fragment(fragment)).strip(),
                      server, port)
    if not node or not data.get('id'):
        return None

    node['uuid'] = normalize_uuid(data.get('id'))
    if not node['uuid']:
        return None
    node['alter_id'] = _as_int(data.get('aid'), 0)
    node['cipher'] = str(data.get('scy') or 'auto').strip() or 'auto'
    node['network'] = normalize_network(data.get('net'))
    node['path'] = str(data.get('path') or '').strip()
    node['host'] = str(data.get('host') or '').strip()
    node['service_name'] = node['path'] if node['network'] == 'grpc' else ''
    node['tls'] = str(data.get('tls') or '').strip().lower() in ('tls', 'reality', 'true')
    node['sni'] = str(data.get('sni') or node['host'] or '').strip()
    node['alpn'] = _alpn_list(data.get('alpn'))
    node['fp'] = str(data.get('fp') or '').strip()
    return node


def _parse_vless(uri):
    parts = urlsplit(uri)
    node = _base_node('vless', _name_from_fragment(parts.fragment),
                      (parts.hostname or '').strip('[]'), _as_int(parts.port))
    if not node or not parts.username:
        return None

    query = _query_dict(parts)
    node['uuid'] = normalize_uuid(unquote(parts.username))
    if not node['uuid']:
        return None
    node['flow'] = _first(query, 'flow')
    node['network'] = normalize_network(_first(query, 'type'))
    node['path'] = _first(query, 'path') or '/'
    node['host'] = _first(query, 'host')
    # xhttp / splithttp mode (auto, packet-up, stream-up, stream-one)
    node['xhttp_mode'] = _first(query, 'mode')
    node['service_name'] = _first(query, 'serviceName', 'servicename') or (
        node['path'] if node['network'] == 'grpc' else '')
    node['sni'] = _first(query, 'sni', 'peer') or node['host']
    node['fp'] = _first(query, 'fp')
    node['alpn'] = _alpn_list(_first(query, 'alpn'))
    node['insecure'] = _truthy(_first(query, 'allowInsecure', 'insecure'))
    security = (_first(query, 'security') or 'none').lower()
    node['tls'] = security in ('tls', 'reality', 'xtls')
    node['reality'] = security == 'reality'
    node['reality_pbk'] = _first(query, 'pbk')
    node['reality_sid'] = normalize_short_id(_first(query, 'sid'))
    if node['reality_pbk']:
        node['tls'] = True
    return node


def _parse_trojan(uri):
    parts = urlsplit(uri)
    node = _base_node('trojan', _name_from_fragment(parts.fragment),
                      (parts.hostname or '').strip('[]'), _as_int(parts.port))
    if not node or not parts.username:
        return None

    query = _query_dict(parts)
    # Passwords may contain colons, which urlsplit splits into username/password;
    # join them back together here.
    password = unquote(parts.username)
    if parts.password:
        password = f"{password}:{unquote(parts.password)}"
    node['password'] = password.strip()
    node['network'] = normalize_network(_first(query, 'type'))
    node['path'] = _first(query, 'path') or '/'
    node['host'] = _first(query, 'host')
    node['xhttp_mode'] = _first(query, 'mode')
    node['service_name'] = _first(query, 'serviceName') or (
        node['path'] if node['network'] == 'grpc' else '')
    node['sni'] = _first(query, 'sni', 'peer') or node['host']
    node['fp'] = _first(query, 'fp')
    node['alpn'] = _alpn_list(_first(query, 'alpn'))
    node['insecure'] = _truthy(_first(query, 'allowInsecure', 'insecure'))
    security = (_first(query, 'security') or 'tls').lower()
    node['tls'] = security != 'none'
    node['reality'] = security == 'reality'
    # trojan + REALITY is also common (security=reality&pbk=...&sid=...).
    # It used to read only security, dropping the key, so clients connected with
    # plain TLS and always failed.
    node['reality_pbk'] = _first(query, 'pbk')
    node['reality_sid'] = normalize_short_id(_first(query, 'sid'))
    if node['reality_pbk']:
        node['tls'] = True
    return node


def _parse_hysteria2(uri):
    if uri.startswith('hy2://'):
        uri = 'hysteria2://' + uri[len('hy2://'):]
    parts = urlsplit(uri)
    node = _base_node('hysteria2', _name_from_fragment(parts.fragment),
                      (parts.hostname or '').strip('[]'), _as_int(parts.port))
    if not node:
        return None

    query = _query_dict(parts)
    password = unquote(parts.username or '')
    if parts.password:
        password = f"{password}:{unquote(parts.password)}"
    if not password:
        return None

    node['password'] = password
    node['sni'] = _first(query, 'sni', 'peer')
    node['insecure'] = _truthy(_first(query, 'insecure', 'allowInsecure'))
    node['obfs'] = _first(query, 'obfs')
    node['obfs_password'] = _first(query, 'obfs-password', 'obfs_password')
    node['alpn'] = _alpn_list(_first(query, 'alpn'))
    node['tls'] = True
    return node


def _parse_tuic(uri):
    parts = urlsplit(uri)
    node = _base_node('tuic', _name_from_fragment(parts.fragment),
                      (parts.hostname or '').strip('[]'), _as_int(parts.port))
    if not node or not parts.username:
        return None

    query = _query_dict(parts)
    userinfo = unquote(parts.username)
    if ':' in userinfo:
        node['uuid'], node['password'] = userinfo.split(':', 1)
    else:
        node['uuid'] = userinfo
        node['password'] = unquote(parts.password or '')
    # Normalize the 32-char dashless form to a standard UUID too; unnormalized
    # values are left for the exit gate to judge.
    node['uuid'] = normalize_uuid(node['uuid']) or node['uuid']
    node['sni'] = _first(query, 'sni', 'peer')
    node['alpn'] = _alpn_list(_first(query, 'alpn'))
    node['insecure'] = _truthy(_first(query, 'insecure', 'allowInsecure'))
    node['congestion_control'] = _first(query, 'congestion_control', 'congestion-controller')
    node['udp_relay_mode'] = _first(query, 'udp_relay_mode', 'udp-relay-mode')
    node['tls'] = True
    return node


def _parse_ss(uri):
    # Some sources use the long shadowsocks:// scheme; slicing by a fixed length
    # would cut at the wrong position.
    _, body = uri.split('://', 1)
    name = ''
    if '#' in body:
        body, fragment = body.split('#', 1)
        name = _name_from_fragment(fragment)

    query = {}
    if '?' in body:
        body, query_string = body.split('?', 1)
        query = {k: v[0] for k, v in parse_qs(query_string).items()}

    if '@' in body:
        userinfo, hostport = body.rsplit('@', 1)
        if ':' in userinfo:
            method, password = userinfo.split(':', 1)
            method, password = unquote(method), unquote(password)
        else:
            decoded = _b64decode(userinfo)
            if ':' not in decoded:
                return None
            method, password = decoded.split(':', 1)
    else:
        decoded = _b64decode(body)
        if '@' not in decoded:
            return None
        userinfo, hostport = decoded.rsplit('@', 1)
        if ':' not in userinfo:
            return None
        method, password = userinfo.split(':', 1)

    if ':' not in hostport:
        return None
    server, port_text = hostport.rsplit(':', 1)
    server = server.strip().strip('[]')
    port = _as_int(port_text)
    node = _base_node('ss', name, server, port)
    if not node:
        return None

    method = normalize_ss_method(method)
    if method not in CLASH_SS_CIPHERS:
        return None

    node['method'] = method
    node['password'] = password

    # Plugin parameters look like plugin=v2ray-plugin;mode=websocket;host=a.com;path=/ws.
    # Passing the whole string to the client silently breaks it, so split it into
    # plugin name and options.
    raw_plugin = (query.get('plugin') or '').strip()
    plugin_name, plugin_opts = '', ''
    if raw_plugin:
        pieces = raw_plugin.split(';')
        plugin_name = pieces[0].strip()
        plugin_opts = ';'.join(pieces[1:]).strip()
    if not plugin_opts:
        plugin_opts = (query.get('plugin_opts') or query.get('plugin-opts') or '').strip()
    node['plugin'] = plugin_name
    node['plugin_opts'] = plugin_opts
    return node


def _parse_ssr(uri):
    raw = _b64decode(uri[len('ssr://'):])
    if not raw:
        return None

    main, _, query_string = raw.partition('/?')
    tail = main.rsplit(':', 5)
    if len(tail) != 6:
        return None
    server, port_text, protocol, method, obfs, password_b64 = tail

    port = _as_int(port_text)
    server = server.strip().strip('[]')
    node = _base_node('ssr', '', server, port)
    if not node:
        return None

    method = normalize_ss_method(method)
    if method not in CLASH_SS_CIPHERS:
        return None

    query = {}
    if query_string:
        query = {k: _b64decode(v[0]) for k, v in parse_qs(query_string).items()}

    node['method'] = method
    node['password'] = _b64decode(password_b64)
    node['protocol'] = protocol.strip() or 'origin'
    node['protocol_param'] = query.get('protoparam', '')
    node['obfs'] = obfs.strip() or 'plain'
    node['obfs_param'] = query.get('obfsparam', '')
    node['name'] = query.get('remarks', '')
    return node


def _masque_node(name, server, port):
    if not server or not port:
        return None
    return {'type': 'masque', 'name': name, 'server': server, 'port': port}


def _masque_dns(value):
    if isinstance(value, str):
        items = value.split(',')
    elif isinstance(value, (list, tuple)):
        items = value
    else:
        return []
    return [str(item).strip() for item in items if str(item).strip()]


def _parse_masque(uri):
    """Shadowrocket / ClashMi `masque://host:port?publicKey=&privateKey=...#name` link."""
    parts = urlsplit(uri)
    node = _masque_node(_name_from_fragment(parts.fragment),
                        (parts.hostname or '').strip('[]'), _as_int(parts.port))
    if not node:
        return None

    query = _query_dict(parts)
    node['private_key'] = _first(query, 'privateKey', 'private-key', 'private_key')
    node['public_key'] = _first(query, 'publicKey', 'public-key', 'public_key')
    if not node['private_key'] or not node['public_key']:
        return None
    node['ip'] = _first(query, 'ip')
    node['ipv6'] = _first(query, 'ipv6')
    node['sni'] = _first(query, 'sni')
    node['uri'] = _first(query, 'uri')
    node['mtu'] = _as_int(_first(query, 'mtu'), 0)
    node['udp'] = _truthy(_first(query, 'udp') or '1')
    node['dns'] = _masque_dns(_first(query, 'dns'))
    node['remote_dns_resolve'] = bool(node['dns']) and _truthy(_first(query, 'remote-dns-resolve') or '1')
    node['congestion_controller'] = _first(query, 'cc', 'congestion-controller')
    node['network'] = _first(query, 'network').lower()
    return node


def parse_masque_proxy(proxy):
    """mihomo `type: masque` proxy mapping (from Files/masque/proxies.yaml) -> unified node."""
    if not isinstance(proxy, dict):
        return None
    server = str(proxy.get('server') or '').strip().strip('[]')
    node = _masque_node(str(proxy.get('name') or '').strip(), server,
                        _as_int(proxy.get('port')))
    if not node:
        return None
    node['private_key'] = str(proxy.get('private-key') or '').strip()
    node['public_key'] = str(proxy.get('public-key') or '').strip()
    if not node['private_key'] or not node['public_key']:
        return None
    node['ip'] = str(proxy.get('ip') or '').strip()
    node['ipv6'] = str(proxy.get('ipv6') or '').strip()
    node['sni'] = str(proxy.get('sni') or '').strip()
    node['uri'] = str(proxy.get('uri') or '').strip()
    node['mtu'] = _as_int(proxy.get('mtu'), 0)
    node['udp'] = _truthy(proxy.get('udp', True))
    node['dns'] = _masque_dns(proxy.get('dns'))
    node['remote_dns_resolve'] = bool(node['dns']) and _truthy(proxy.get('remote-dns-resolve'))
    node['congestion_controller'] = str(proxy.get('congestion-controller') or '').strip()
    node['network'] = str(proxy.get('network') or '').strip().lower()
    return node


def masque_node_to_uri(node):
    """Unified masque node -> Shadowrocket-compatible `masque://` share link."""
    host = str(node['server'])
    if ':' in host and not host.startswith('['):
        host = f'[{host}]'
    params = [
        ('publicKey', node.get('public_key', '')),
        ('privateKey', node.get('private_key', '')),
    ]
    if node.get('ip'):
        params.append(('ip', node['ip']))
    if node.get('ipv6'):
        params.append(('ipv6', node['ipv6']))
    if node.get('dns'):
        params.append(('dns', ','.join(node['dns'])))
    params.append(('udp', '1' if node.get('udp', True) else '0'))
    if node.get('mtu'):
        params.append(('mtu', str(node['mtu'])))
    if node.get('sni'):
        params.append(('sni', node['sni']))
    query = '&'.join(f'{key}={quote(str(value), safe="")}' for key, value in params if value != '')
    name = quote(str(node.get('name') or ''), safe='')
    return f'masque://{host}:{node["port"]}?{query}#{name}'


_PARSERS = {
    'vmess': _parse_vmess,
    'vless': _parse_vless,
    'trojan': _parse_trojan,
    'ss': _parse_ss,
    'ssr': _parse_ssr,
    'hysteria2': _parse_hysteria2,
    'tuic': _parse_tuic,
    'tuic5': _parse_tuic,
    'masque': _parse_masque,
}


def parse_uri(uri):
    """Parse a share link into a unified node dict; return None if it cannot be parsed."""
    if not isinstance(uri, str):
        return None
    uri = uri.strip()
    scheme = uri.split('://', 1)[0].lower() if '://' in uri else ''
    if scheme == 'hy2':
        scheme = 'hysteria2'
    elif scheme == 'shadowsocks':
        scheme = 'ss'
    parser = _PARSERS.get(scheme)
    if not parser:
        return None
    try:
        node = parser(uri)
    except Exception:
        return None
    if not node or node['type'] not in SUPPORTED_TYPES:
        return None
    if not node.get('name'):
        node['name'] = f"{node['server']}:{node['port']}"
    return node


def is_valid_ss(uri):
    """Return whether an ss:// link is really a usable Shadowsocks link."""
    node = _parse_ss(uri) if isinstance(uri, str) and uri.startswith('ss://') else None
    return node is not None


# --------------------------------------------------------------------------
# Clash (mihomo / Clash.Meta) output
# --------------------------------------------------------------------------

def _clash_transport(proxy, node):
    network = node.get('network', 'tcp')
    if network == 'ws':
        proxy['network'] = 'ws'
        opts = {'path': node.get('path') or '/'}
        if node.get('host'):
            opts['headers'] = {'Host': node['host']}
        proxy['ws-opts'] = opts
    elif network == 'httpupgrade':
        # mihomo has no standalone httpupgrade transport; the equivalent is ws + v2ray-http-upgrade.
        proxy['network'] = 'ws'
        opts = {'path': node.get('path') or '/', 'v2ray-http-upgrade': True}
        if node.get('host'):
            opts['headers'] = {'Host': node['host']}
        proxy['ws-opts'] = opts
    elif network == 'grpc':
        proxy['network'] = 'grpc'
        proxy['grpc-opts'] = {'grpc-service-name': node.get('service_name') or ''}
    elif network == 'h2':
        proxy['network'] = 'h2'
        opts = {'path': node.get('path') or '/'}
        if node.get('host'):
            opts['host'] = [node['host']]
        proxy['h2-opts'] = opts
    elif network == 'xhttp':
        proxy['network'] = 'xhttp'
        opts = {'path': node.get('path') or '/'}
        # mihomo's xhttp-opts.host **must be a string**: an array triggers
        # `expected type 'string', got unconvertible type '[]interface {}'`
        # and rejects the whole config (the opposite of h2-opts.host -- do not mix them up).
        if node.get('host'):
            opts['host'] = str(node['host'])
        mode = str(node.get('xhttp_mode') or '').strip().lower()
        if mode in XHTTP_MODES:
            opts['mode'] = mode
        proxy['xhttp-opts'] = opts


def _clash_tls(proxy, node):
    if not node.get('tls'):
        return
    proxy['tls'] = True
    if node.get('sni'):
        proxy['servername'] = node['sni']
    if node.get('insecure'):
        proxy['skip-cert-verify'] = True
    if node.get('fp'):
        proxy['client-fingerprint'] = node['fp']
    if node.get('alpn'):
        proxy['alpn'] = node['alpn']
    if node.get('reality_pbk'):
        reality = {'public-key': node['reality_pbk']}
        if node.get('reality_sid'):
            reality['short-id'] = node['reality_sid']
        proxy['reality-opts'] = reality


def _ss_plugin_options(node):
    """Parse plugin_opts `k=v;k2=v2` into a dict; bare keys (like tls) become 'true'."""
    options = {}
    for item in (node.get('plugin_opts') or '').split(';'):
        item = item.strip()
        if not item:
            continue
        if '=' in item:
            key, value = item.split('=', 1)
            options[key.strip().lower()] = value.strip()
        else:
            options[item.lower()] = 'true'
    return options


def _clash_ss_plugin(proxy, node):
    """Handle the Shadowsocks plugin; return False if Clash cannot express it."""
    raw = (node.get('plugin') or '').strip().lower()
    if not raw:
        return True

    plugin = SS_PLUGIN_ALIASES.get(raw)
    if not plugin:
        # An unknown plugin must not be downgraded to bare SS, or clients connect
        # to the port but fail the handshake.
        return False

    options = _ss_plugin_options(node)

    if plugin == 'obfs-local':
        proxy['plugin'] = 'obfs'
        plugin_opts = {'mode': options.get('obfs') or options.get('mode') or 'http'}
        host = options.get('obfs-host') or options.get('host')
        if host:
            plugin_opts['host'] = host
        proxy['plugin-opts'] = plugin_opts
        return True

    if plugin == 'v2ray-plugin':
        proxy['plugin'] = 'v2ray-plugin'
        mode = (options.get('mode') or 'websocket').lower()
        plugin_opts = {'mode': 'websocket' if mode in ('ws', 'websocket') else mode}
        for key in ('host', 'path'):
            if options.get(key):
                plugin_opts[key] = options[key]
        if _truthy(options.get('tls', '')) or options.get('tls') in ('1', 'true'):
            plugin_opts['tls'] = True
        proxy['plugin-opts'] = plugin_opts
        return True

    if plugin == 'shadow-tls':
        proxy['plugin'] = 'shadow-tls'
        plugin_opts = {}
        for key in ('host', 'password', 'version'):
            if options.get(key):
                plugin_opts[key] = options[key]
        proxy['plugin-opts'] = plugin_opts
        return True

    return False


def clash_proxy(node):
    """Node dict -> Clash proxy entry; return None if Clash cannot express it."""
    name = node['name']
    proxy = {'name': name, 'type': node['type'],
             'server': node['server'], 'port': node['port']}
    node_type = node['type']

    if node_type == 'vmess':
        proxy['uuid'] = node['uuid']
        proxy['alterId'] = node.get('alter_id', 0)
        proxy['cipher'] = node.get('cipher') or 'auto'
        proxy['udp'] = True
        _clash_tls(proxy, node)
        _clash_transport(proxy, node)

    elif node_type == 'vless':
        proxy['uuid'] = node['uuid']
        proxy['udp'] = True
        if node.get('flow'):
            proxy['flow'] = node['flow']
        _clash_tls(proxy, node)
        _clash_transport(proxy, node)

    elif node_type == 'trojan':
        proxy['password'] = node['password']
        proxy['udp'] = True
        _clash_tls(proxy, node)
        _clash_transport(proxy, node)

    elif node_type == 'ss':
        proxy['cipher'] = node['method']
        proxy['password'] = node['password']
        proxy['udp'] = True
        # A failed plugin mapping must not be downgraded to bare SS (it would not
        # connect); drop the node instead.
        if not _clash_ss_plugin(proxy, node):
            return None

    elif node_type == 'ssr':
        proxy['cipher'] = node['method']
        proxy['password'] = node['password']
        proxy['protocol'] = node.get('protocol') or 'origin'
        proxy['obfs'] = node.get('obfs') or 'plain'
        if node.get('protocol_param'):
            proxy['protocol-param'] = node['protocol_param']
        if node.get('obfs_param'):
            proxy['obfs-param'] = node['obfs_param']
        proxy['udp'] = True

    elif node_type == 'hysteria2':
        proxy['password'] = node['password']
        if node.get('sni'):
            proxy['sni'] = node['sni']
        # hy2 runs over HTTP/3 and servers usually only accept h3; dropping alpn
        # from the share link makes the QUIC handshake fail ("node connects but no traffic").
        if node.get('alpn'):
            proxy['alpn'] = node['alpn']
        if node.get('insecure'):
            proxy['skip-cert-verify'] = True
        if node.get('obfs'):
            proxy['obfs'] = node['obfs']
            proxy['obfs-password'] = node.get('obfs_password', '')

    elif node_type == 'tuic':
        proxy['uuid'] = node['uuid']
        proxy['password'] = node['password']
        if node.get('sni'):
            proxy['sni'] = node['sni']
        if node.get('alpn'):
            proxy['alpn'] = node['alpn']
        if node.get('congestion_control'):
            proxy['congestion-controller'] = node['congestion_control']
        if node.get('udp_relay_mode'):
            proxy['udp-relay-mode'] = node['udp_relay_mode']
        if node.get('insecure'):
            proxy['skip-cert-verify'] = True

    elif node_type == 'masque':
        proxy['private-key'] = node['private_key']
        proxy['public-key'] = node['public_key']
        if node.get('ip'):
            proxy['ip'] = node['ip']
        if node.get('ipv6'):
            proxy['ipv6'] = node['ipv6']
        if node.get('uri'):
            proxy['uri'] = node['uri']
        if node.get('sni'):
            proxy['sni'] = node['sni']
        if node.get('mtu'):
            proxy['mtu'] = node['mtu']
        proxy['udp'] = bool(node.get('udp', True))
        if node.get('network'):
            proxy['network'] = node['network']
        if node.get('congestion_controller'):
            proxy['congestion-controller'] = node['congestion_controller']
        if node.get('remote_dns_resolve') and node.get('dns'):
            proxy['remote-dns-resolve'] = True
            proxy['dns'] = list(node['dns'])

    return proxy


# --------------------------------------------------------------------------
# The last gate before output
#
# Clients **reject the whole config** on an "unrecognized field value" instead of
# skipping a single entry: a wrong cipher, an invalid UUID, a wrong 2022 key
# length, an unknown transport ... any one of them shows "import failed" to the
# user. So every node goes through a whitelist validation before writing; better
# to drop one node than invalidate 2000 entries of config.
# --------------------------------------------------------------------------

def _port_ok(port):
    try:
        return 0 < int(port) < 65536
    except (TypeError, ValueError):
        return False


def sanitize_clash_proxy(proxy, node):
    """Validate and fix a Clash proxy; return (proxy, '') or (None, drop reason)."""
    if not proxy:
        return None, 'unsupported'

    node_type = str(proxy.get('type') or '')
    if not str(proxy.get('server') or '').strip():
        return None, 'server'
    if not _port_ok(proxy.get('port')):
        return None, 'port'
    if not str(proxy.get('name') or '').strip():
        return None, 'name'

    if node_type in ('vmess', 'vless', 'trojan'):
        if (node.get('network') or 'tcp').lower() not in CLASH_NETWORKS:
            return None, f"network:{node.get('network')}"
        if (node.get('network') or '').lower() == 'xhttp':
            # Both fields cause "reject the whole config" if wrong; double-check at the exit.
            opts = proxy.get('xhttp-opts')
            if isinstance(opts, dict):
                if 'host' in opts and not isinstance(opts['host'], str):
                    opts['host'] = str(opts['host'][0]) if opts['host'] else ''
                    if not opts['host']:
                        opts.pop('host')
                mode = str(opts.get('mode') or '').lower()
                if mode and mode not in XHTTP_MODES:
                    opts.pop('mode', None)
                elif mode:
                    opts['mode'] = mode

    if node_type in ('vmess', 'vless'):
        if not UUID_DASHED.match(str(proxy.get('uuid') or '')):
            return None, 'uuid'
        if node_type == 'vmess':
            security = str(proxy.get('cipher') or 'auto').lower()
            proxy['cipher'] = security if security in V2RAY_SECURITY else 'auto'

    if node_type in ('ss', 'ssr'):
        cipher = str(proxy.get('cipher') or '').lower()
        if cipher not in CLASH_SS_CIPHERS:
            return None, f'cipher:{cipher}'
        if not str(proxy.get('password') or ''):
            return None, 'password'
        if not ss_key_len_ok(cipher, proxy['password']):
            return None, f'key:{cipher}'

    if node_type == 'ssr':
        # mihomo validates SSR protocol / obfs at the whole-config level too.
        protocol = str(proxy.get('protocol') or 'origin').lower()
        if protocol not in SSR_PROTOCOLS:
            return None, f'ssr-protocol:{protocol}'
        obfs = str(proxy.get('obfs') or 'plain').lower()
        if obfs not in SSR_OBFS:
            return None, f'ssr-obfs:{obfs}'

    if node_type in ('trojan', 'hysteria2', 'tuic'):
        if not str(proxy.get('password') or ''):
            return None, 'password'

    fingerprint = proxy.get('client-fingerprint')
    if fingerprint:
        normalized = normalize_fingerprint(fingerprint)
        if normalized:
            proxy['client-fingerprint'] = normalized
        else:
            proxy.pop('client-fingerprint', None)

    # A link with security=reality but no pbk can never connect: the client does a
    # plain TLS handshake while the server demands REALITY, ending in "node
    # connects but no traffic". Drop such fragments outright.
    if node.get('reality') and not node.get('reality_pbk'):
        return None, 'reality'

    reality = proxy.get('reality-opts') or {}
    if reality.get('public-key') is not None:
        if base64_byte_len(reality.get('public-key')) != 32:
            return None, 'reality-key'
        short_id = reality.get('short-id')
        if short_id is not None and not SHORT_ID_RE.match(str(short_id)):
            reality.pop('short-id', None)

    if proxy.get('flow') and proxy['flow'] not in CLASH_FLOWS:
        proxy.pop('flow', None)

    if node_type == 'hysteria2':
        if proxy.get('obfs') not in HY2_OBFS_TYPES or \
                not str(proxy.get('obfs-password') or ''):
            proxy.pop('obfs', None)
            proxy.pop('obfs-password', None)

    if node_type == 'tuic':
        # mihomo's tuic parses uuid as a UUID; an invalid value also fails the whole config.
        if not UUID_DASHED.match(str(proxy.get('uuid') or '')):
            return None, 'uuid'
        if proxy.get('congestion-controller') not in TUIC_CONGESTION:
            proxy.pop('congestion-controller', None)
        if proxy.get('udp-relay-mode') not in TUIC_UDP_RELAY:
            proxy.pop('udp-relay-mode', None)

    if node_type == 'masque':
        # mihomo parses both keys while loading the config; one bad key rejects the whole file.
        if not masque_key_ok(proxy.get('private-key')) or not masque_key_ok(proxy.get('public-key')):
            return None, 'masque-key'
        # mihomo errors with "missing local address" when neither ip nor ipv6 is usable.
        if not _ip_ok(proxy.get('ip')) and not _ip_ok(proxy.get('ipv6')):
            return None, 'masque-ip'
        for field in ('ip', 'ipv6'):
            value = proxy.get(field)
            if value and not _ip_ok(value):
                proxy.pop(field, None)
        mtu = proxy.get('mtu')
        if mtu is not None:
            try:
                mtu = int(mtu)
            except (TypeError, ValueError):
                proxy.pop('mtu', None)
            else:
                if 576 <= mtu <= 65535:
                    proxy['mtu'] = mtu
                else:
                    proxy.pop('mtu', None)
        network = str(proxy.get('network') or '').lower()
        if network:
            if network in MASQUE_NETWORKS:
                proxy['network'] = network
            else:
                proxy.pop('network', None)
        controller = str(proxy.get('congestion-controller') or '').lower()
        if controller:
            if controller in TUIC_CONGESTION:
                proxy['congestion-controller'] = controller
            else:
                proxy.pop('congestion-controller', None)
        dns = proxy.get('dns')
        clean_dns = [str(item).strip() for item in dns if _ip_ok(item)] if isinstance(dns, list) else []
        if proxy.get('remote-dns-resolve') and clean_dns:
            proxy['remote-dns-resolve'] = True
            proxy['dns'] = clean_dns
        else:
            proxy.pop('remote-dns-resolve', None)
            proxy.pop('dns', None)

    alpn = proxy.get('alpn')
    if alpn:
        cleaned = [str(item).strip() for item in alpn if str(item).strip()]
        if cleaned:
            proxy['alpn'] = cleaned
        else:
            proxy.pop('alpn', None)

    return proxy, ''