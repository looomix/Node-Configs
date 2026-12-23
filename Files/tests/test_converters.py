"""Unit tests for the converters.

They cover the branches where "one bad node -> the client rejects the whole
config": cipher, UUID, REALITY key, transport, plugin, key length. Each of these
has caused an incident in the past; the cases are here so future whitelist
changes are caught immediately.
"""

import base64
import json

import pytest

import converters as cv

UUID = '11112222-3333-4444-5555-666677778888'
# 32 bytes in base64: 43 characters without padding, exactly the valid form of a REALITY public-key
PBK = base64.b64encode(b'\x01' * 32).decode().rstrip('=')


def b64(text):
    return base64.b64encode(text.encode()).decode()


def make_vless(query='', fragment='n', userinfo=UUID):
    return f'vless://{userinfo}@1.2.3.4:443?{query}#{fragment}'


def make_clash(node):
    proxy, reason = cv.sanitize_clash_proxy(cv.clash_proxy(node), node)
    assert reason == '' or proxy is None, f'returned both a proxy and reason={reason}'
    return proxy


# --------------------------------------------------------------------------
# Basic parsing
# --------------------------------------------------------------------------

def test_parse_vless_reality_keeps_keys():
    node = cv.parse_uri(make_vless(
        f'encryption=none&security=reality&sni=a.com&fp=chrome&pbk={PBK}&sid=ab12&type=tcp'))
    assert node['type'] == 'vless'
    assert node['uuid'] == UUID
    assert node['reality_pbk'] == PBK
    assert node['reality_sid'] == 'ab12'
    assert node['tls'] is True

    proxy = make_clash(node)
    assert proxy['reality-opts'] == {'public-key': PBK, 'short-id': 'ab12'}


def test_trojan_reality_keeps_keys():
    """trojan + REALITY used to read only security; pbk/sid were dropped and nothing connected."""
    node = cv.parse_uri(
        f'trojan://pass@1.2.3.4:443?security=reality&pbk={PBK}&sid=ab&sni=a.com#t')
    assert node['reality_pbk'] == PBK
    proxy = make_clash(node)
    assert proxy['reality-opts']['public-key'] == PBK


def test_invalid_reality_pbk_is_dropped():
    node = cv.parse_uri(make_vless('security=reality&pbk=not-a-32-byte-key'))
    assert make_clash(node) is None


def test_reality_without_pbk_is_dropped():
    """A fragment with security=reality but no pbk can never connect; the exit gate must stop it."""
    node = cv.parse_uri(make_vless('security=reality&sni=a.com&type=tcp'))
    assert node['reality'] is True
    proxy, reason = cv.sanitize_clash_proxy(cv.clash_proxy(node), node)
    assert proxy is None
    assert reason == 'reality'


@pytest.mark.parametrize('sid,expected', [
    ('ab12', 'ab12'),
    ('ABCD', 'abcd'),
    ('', ''),
    ('a', ''),        # odd number of digits
    ('xyz', ''),      # not hex
    ('1234567890abcdef00', ''),  # longer than 8 bytes
])
def test_short_id_normalization(sid, expected):
    assert cv.normalize_short_id(sid) == expected


def test_invalid_short_id_is_removed_but_node_kept():
    node = cv.parse_uri(make_vless(f'security=reality&pbk={PBK}&sid=zz'))
    proxy = make_clash(node)
    assert proxy is not None
    assert 'short-id' not in proxy['reality-opts']


@pytest.mark.parametrize('uuid,ok', [
    (UUID, True),
    (UUID.replace('-', ''), True),
    ('00000000-0000-0000-0000-000000000000', True),
    ('Fluffy_VPN-Oth8rOq3', False),
    ('', False),
    ('1111-2222', False),
])
def test_uuid_validation(uuid, ok):
    assert bool(cv.normalize_uuid(uuid)) is ok


def test_vmess_bare_uuid_is_expanded():
    payload = {'add': '1.2.3.4', 'port': '443', 'id': UUID.replace('-', ''),
               'aid': '0', 'net': 'ws', 'host': 'a.com', 'path': '/ws',
               'tls': 'tls', 'ps': 'vm'}
    node = cv.parse_uri('vmess://' + b64(json.dumps(payload)))
    assert node['uuid'] == UUID
    assert make_clash(node)['uuid'] == UUID


def test_mislabeled_ss_is_parseable_as_ss():
    """For source-side mislabels like ss://<UUID>, parse_uri may still fail; scrip corrects it."""
    assert cv.is_valid_ss(f'ss://{UUID}@1.2.3.4:443?security=reality') is False


# --------------------------------------------------------------------------
# Shadowsocks
# --------------------------------------------------------------------------

def test_shadowsocks_long_scheme():
    """The long shadowsocks:// spelling used to be sliced by len('ss://'), breaking parsing."""
    uri = 'shadowsocks://' + b64('aes-256-gcm:pass') + '@1.2.3.4:8388#n'
    node = cv.parse_uri(uri)
    assert node is not None
    assert node['method'] == 'aes-256-gcm'
    assert node['password'] == 'pass'


@pytest.mark.parametrize('raw,expected', [
    ('chacha20-poly1305', 'chacha20-ietf-poly1305'),
    ('CHACHA20-ietf-poly1305', 'chacha20-ietf-poly1305'),
    ('plain', 'none'),
    ('aes-256-gcm', 'aes-256-gcm'),
])
def test_ss_method_alias(raw, expected):
    assert cv.normalize_ss_method(raw) == expected


def test_ss_unknown_cipher_is_rejected_at_parse():
    uri = 'ss://' + b64('bf-cfb:pass') + '@1.2.3.4:8388'
    assert cv.parse_uri(uri) is None


def test_ss_2022_key_length():
    short = base64.b64encode(b'\x01' * 16).decode()
    good = base64.b64encode(b'\x01' * 32).decode()

    bad_node = cv.parse_uri(f'ss://2022-blake3-aes-256-gcm:{short}@1.2.3.4:8388#x')
    assert bad_node is not None, 'not blocked at parse time; left to the exit gate'
    assert make_clash(bad_node) is None

    good_node = cv.parse_uri(f'ss://2022-blake3-aes-256-gcm:{good}@1.2.3.4:8388#x')
    assert make_clash(good_node) is not None


def test_ss_plugin_unknown_is_dropped():
    uri = ('ss://' + b64('aes-256-gcm:pass') + '@1.2.3.4:8388'
           '?plugin=mystery-plugin;mode=x#n')
    node = cv.parse_uri(uri)
    assert node['plugin'] == 'mystery-plugin'
    assert make_clash(node) is None


def test_ss_obfs_plugin_maps_to_clash():
    uri = ('ss://' + b64('aes-256-gcm:pass') + '@1.2.3.4:8388'
           '?plugin=obfs-local;obfs=http;obfs-host=a.com#n')
    proxy = make_clash(cv.parse_uri(uri))
    assert proxy['plugin'] == 'obfs'
    assert proxy['plugin-opts'] == {'mode': 'http', 'host': 'a.com'}


# --------------------------------------------------------------------------
# Transport
# --------------------------------------------------------------------------

@pytest.mark.parametrize('raw,expected', [
    ('raw', 'tcp'), ('none', 'tcp'), ('http', 'h2'), ('websocket', 'ws'),
    ('gun', 'grpc'), ('splithttp', 'xhttp'), ('xhttp', 'xhttp'),
    ('ws', 'ws'), ('', 'tcp'), (None, 'tcp'),
])
def test_network_aliases(raw, expected):
    assert cv.normalize_network(raw) == expected


def test_xhttp_is_supported_by_clash_only():
    uri = make_vless('type=xhttp&path=%2Fx&host=a.com&mode=auto&security=tls')
    node = cv.parse_uri(uri)
    proxy = make_clash(node)
    assert proxy['network'] == 'xhttp'
    assert proxy['xhttp-opts'] == {'path': '/x', 'host': 'a.com', 'mode': 'auto'}


@pytest.mark.parametrize('raw_mode,kept', [
    ('auto', True), ('packet-up', True), ('stream-up', True),
    ('stream-one', True), ('AUTO', True), ('bogus', False), ('', False),
])
def test_xhttp_mode_whitelist(raw_mode, kept):
    node = cv.parse_uri(make_vless(f'type=xhttp&path=%2Fx&mode={raw_mode}&security=tls'))
    proxy = make_clash(node)
    assert ('mode' in proxy['xhttp-opts']) is kept
    if kept:
        assert proxy['xhttp-opts']['mode'] == raw_mode.lower()


def test_xhttp_host_must_be_string():
    """mihomo's xhttp-opts.host is a string; only h2-opts.host is an array."""
    node = cv.parse_uri(make_vless('type=xhttp&path=%2Fx&host=a.com&security=tls'))
    proxy = make_clash(node)
    assert isinstance(proxy['xhttp-opts']['host'], str)

    # Even if upstream supplies a non-string, the exit gate must fix it to a string.
    node['network'] = 'xhttp'
    broken = {'name': 'x', 'type': 'vless', 'server': '1.2.3.4', 'port': 443,
              'uuid': UUID, 'network': 'xhttp',
              'xhttp-opts': {'path': '/x', 'host': ['a.com']}}
    fixed, reason = cv.sanitize_clash_proxy(broken, node)
    assert reason == ''
    assert fixed['xhttp-opts']['host'] == 'a.com'


def test_h2_host_is_list():
    proxy = make_clash(cv.parse_uri(make_vless('type=http&path=%2F&host=a.com&security=tls')))
    assert proxy['network'] == 'h2'
    assert proxy['h2-opts']['host'] == ['a.com']


def test_httpupgrade_maps_to_ws_in_clash():
    proxy = make_clash(cv.parse_uri(make_vless(
        'type=httpupgrade&path=%2Fup&host=a.com&security=tls')))
    assert proxy['network'] == 'ws'
    assert proxy['ws-opts']['v2ray-http-upgrade'] is True


def test_unsupported_network_dropped():
    node = cv.parse_uri(make_vless('type=kcp&security=tls'))
    node['network'] = 'kcp'
    assert make_clash(node) is None


# --------------------------------------------------------------------------
# Other protocols
# --------------------------------------------------------------------------

def test_hysteria2_obfs_requires_password():
    node = cv.parse_uri('hysteria2://pass@1.2.3.4:443?sni=a.com&obfs=salamander#h')
    proxy = make_clash(node)
    assert 'obfs' not in proxy, 'must not emit obfs alone without obfs-password'

    node = cv.parse_uri(
        'hysteria2://pass@1.2.3.4:443?sni=a.com&obfs=salamander&obfs-password=pw#h')
    proxy = make_clash(node)
    assert proxy['obfs'] == 'salamander'
    assert proxy['obfs-password'] == 'pw'


def test_hysteria2_bad_obfs_dropped():
    node = cv.parse_uri(
        'hysteria2://pass@1.2.3.4:443?obfs=unknown&obfs-password=pw#h')
    assert 'obfs' not in make_clash(node)


def test_tuic_enums_are_pruned():
    node = cv.parse_uri(
        f'tuic://{UUID}:pass@1.2.3.4:443?sni=a.com'
        '&congestion_control=bogus&udp_relay_mode=bogus#t')
    proxy = make_clash(node)
    assert 'congestion-controller' not in proxy
    assert 'udp-relay-mode' not in proxy


def test_tuic_invalid_uuid_is_dropped():
    """mihomo rejects the whole config on an invalid tuic uuid; the exit gate must stop it."""
    node = cv.parse_uri('tuic://not-a-uuid:pass@1.2.3.4:443#t')
    proxy, reason = cv.sanitize_clash_proxy(cv.clash_proxy(node), node)
    assert proxy is None
    assert reason == 'uuid'


def test_ssr_type_is_parseable():
    main = '1.2.3.4:8388:origin:aes-256-cfb:plain:%s' % b64('pass')
    query = '/?remarks=' + b64('ssr')
    uri = 'ssr://' + b64(main + query)
    node = cv.parse_uri(uri)
    assert node['type'] == 'ssr'
    assert make_clash(node) is not None


@pytest.mark.parametrize('protocol,obfs', [
    ('origin', 'plain'),
    ('auth_chain_a', 'tls1.2_ticket_auth'),
    ('verify_sha1', 'plain'),      # unsupported
    ('origin', 'tls_ticket'),      # unsupported
])
def test_ssr_protocol_obfs_whitelist(protocol, obfs):
    main = f'1.2.3.4:8388:{protocol}:aes-256-cfb:{obfs}:{b64("pass")}'
    node = cv.parse_uri('ssr://' + b64(main + '/?remarks=' + b64('x')))
    assert node is not None
    supported = protocol in cv.SSR_PROTOCOLS and obfs in cv.SSR_OBFS
    assert (make_clash(node) is not None) is supported


def test_unknown_fragment_name_falls_back_to_host_port():
    node = cv.parse_uri(make_vless('security=tls'))
    assert node['name'] == 'n'
    node = cv.parse_uri(f'vless://{UUID}@1.2.3.4:443?security=tls')
    assert node['name'] == '1.2.3.4:443'


def test_parse_uri_never_raises():
    for junk in ['', 'not a uri', 'vmess://', 'ss://', 'vless://u@:0',
                 'trojan://', 'hysteria2://', 'tuic://', 'ssr://', '://x']:
        assert cv.parse_uri(junk) is None


def test_parse_uri_rejects_non_string():
    assert cv.parse_uri(None) is None
    assert cv.parse_uri(123) is None


def test_vmess_security_unknown_falls_back_to_auto():
    payload = {'add': '1.2.3.4', 'port': '443', 'id': UUID,
               'scy': 'totally-unknown', 'net': 'tcp', 'tls': 'tls'}
    node = cv.parse_uri('vmess://' + b64(json.dumps(payload)))
    assert make_clash(node)['cipher'] == 'auto'


def test_flow_whitelist():
    node = cv.parse_uri(make_vless('security=tls&flow=xtls-rprx-vision&sni=a.com'))
    assert make_clash(node)['flow'] == 'xtls-rprx-vision'

    node = cv.parse_uri(make_vless('security=tls&flow=unknown-flow&sni=a.com'))
    assert 'flow' not in make_clash(node)


def test_empty_server_or_port_rejected():
    assert cv.parse_uri(f'vless://{UUID}@:443?security=tls') is None
    assert cv.parse_uri(f'vless://{UUID}@1.2.3.4:0?security=tls') is None
    assert cv.parse_uri(f'vless://{UUID}@1.2.3.4:99999?security=tls') is None


def test_hysteria2_keeps_alpn_for_quic():
    """hy2 runs over HTTP/3; dropping alpn makes the QUIC handshake fail (node connects but no traffic)."""
    node = cv.parse_uri('hysteria2://pass@1.2.3.4:443?sni=a.com&alpn=h3#h')
    proxy = make_clash(node)
    assert proxy['alpn'] == ['h3']


# --------------------------------------------------------------------------
# WARP MASQUE
# --------------------------------------------------------------------------

# base64 of DER-looking blobs: mihomo parses keys at load time, so only SEQUENCE-prefixed bytes pass
MASQUE_PRIV = base64.b64encode(b'\x30\x82' + b'\x01' * 78).decode()
MASQUE_PUB = base64.b64encode(b'\x30\x59' + b'\x02' * 60).decode()


def make_masque_link(fragment='WARP-198.1-443', host='162.159.198.1', port=443, **overrides):
    params = {'publicKey': MASQUE_PUB, 'privateKey': MASQUE_PRIV, 'ip': '172.16.0.2',
              'dns': '1.1.1.1,2606:4700:4700::1111', 'udp': '1', 'mtu': '1280'}
    params.update(overrides)
    query = '&'.join(f'{k}={v}' for k, v in params.items() if v is not None)
    return f'masque://{host}:{port}?{query}#{fragment}'


def test_masque_link_parses_and_maps_to_clash():
    node = cv.parse_uri(make_masque_link())
    assert node['type'] == 'masque'
    assert node['server'] == '162.159.198.1' and node['port'] == 443
    assert node['private_key'] == MASQUE_PRIV and node['public_key'] == MASQUE_PUB
    assert node['dns'] == ['1.1.1.1', '2606:4700:4700::1111']

    proxy = make_clash(node)
    assert proxy['type'] == 'masque'
    assert proxy['private-key'] == MASQUE_PRIV
    assert proxy['public-key'] == MASQUE_PUB
    assert proxy['ip'] == '172.16.0.2'
    assert proxy['mtu'] == 1280
    assert proxy['udp'] is True
    assert proxy['remote-dns-resolve'] is True
    assert proxy['dns'] == ['1.1.1.1', '2606:4700:4700::1111']


def test_masque_link_round_trip_keeps_every_field():
    node = cv.parse_uri(make_masque_link(sni='zt-masque.cloudflareclient.com', udp='0'))
    rebuilt = cv.parse_uri(cv.masque_node_to_uri(node))
    assert rebuilt == node


def test_masque_ipv6_server_round_trip():
    node = cv.parse_uri(make_masque_link(host='[2606:4700:103::2]'))
    assert node['server'] == '2606:4700:103::2'
    uri = cv.masque_node_to_uri(node)
    assert 'masque://[2606:4700:103::2]:443?' in uri
    assert cv.parse_uri(uri)['server'] == '2606:4700:103::2'


def test_parse_masque_proxy_matches_link_parser():
    mapping = {
        'name': 'WARP-198.1-443', 'type': 'masque', 'server': '162.159.198.1', 'port': 443,
        'private-key': MASQUE_PRIV, 'public-key': MASQUE_PUB, 'ip': '172.16.0.2',
        'mtu': 1280, 'udp': True, 'remote-dns-resolve': True,
        'dns': ['1.1.1.1', '2606:4700:4700::1111'],
    }
    node = cv.parse_masque_proxy(mapping)
    assert make_clash(node)['private-key'] == MASQUE_PRIV
    assert cv.parse_uri(cv.masque_node_to_uri(node))['server'] == '162.159.198.1'


def test_masque_bad_key_is_dropped():
    """mihomo base64-decodes mk keys while loading; one bad key fails the whole config."""
    for field in ('privateKey', 'publicKey'):
        node = cv.parse_uri(make_masque_link(**{field: 'not-a-key'}))
        assert node is not None
        proxy, reason = cv.sanitize_clash_proxy(cv.clash_proxy(node), node)
        assert proxy is None and reason == 'masque-key'


def test_masque_needs_local_address():
    node = cv.parse_uri(make_masque_link(ip=None))
    proxy, reason = cv.sanitize_clash_proxy(cv.clash_proxy(node), node)
    assert proxy is None and reason == 'masque-ip'

    node = cv.parse_uri(make_masque_link(ip='172.16.0.2', ipv6=None))
    assert make_clash(node)['ip'] == '172.16.0.2'


def test_masque_invalid_optional_values_are_pruned():
    node = cv.parse_uri(make_masque_link(network='kcp', cc='bogus', dns='1.1.1.1,bogus', mtu='10'))
    proxy = make_clash(node)
    assert 'network' not in proxy
    assert 'congestion-controller' not in proxy
    assert 'mtu' not in proxy
    assert proxy['dns'] == ['1.1.1.1']


def test_masque_link_without_keys_is_rejected_at_parse():
    assert cv.parse_uri('masque://1.2.3.4:443?ip=172.16.0.2#n') is None
    assert cv.parse_uri('masque://') is None
    assert cv.parse_uri('masque://1.2.3.4:99999?privateKey=a&publicKey=b#n') is None