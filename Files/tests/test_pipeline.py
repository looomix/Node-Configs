"""Unit tests for scraping/cleaning: splitting glued links, naming, and health filtering."""

import asyncio
import base64

import health
import scrip


# --------------------------------------------------------------------------
# Splitting glued links
# --------------------------------------------------------------------------

def test_split_single_link_untouched():
    uri = 'vless://u@a.com:443?type=ws#n'
    assert scrip.split_glued_links(uri) == [uri]


def test_split_vless_pair():
    glued = ('vless://u1@a.com:443?type=ws#n1'
             'vless://u2@b.com:443?type=ws#n2')
    assert scrip.split_glued_links(glued) == [
        'vless://u1@a.com:443?type=ws#n1',
        'vless://u2@b.com:443?type=ws#n2',
    ]


def test_split_does_not_cut_at_ss_inside_vless():
    """`ss://` starts at the 4th character of `vless://`, which used to be cut into 'vle' + 'ss://...'."""
    pieces = scrip.split_glued_links('vless://abc@a.com:443#n')
    assert pieces == ['vless://abc@a.com:443#n']


def test_split_mixed_schemes():
    glued = 'vless://u@a.com:443#n1ss://YWVzLTI1Ni1nY206cA==@b.com:8388#n2'
    assert scrip.split_glued_links(glued) == [
        'vless://u@a.com:443#n1',
        'ss://YWVzLTI1Ni1nY206cA==@b.com:8388#n2',
    ]


def test_split_keeps_each_link_in_its_own_category():
    glued = 'ss://YWVzLTI1Ni1nY206cA==@b.com:8388#n2vless://u@a.com:443#n1'
    pieces = scrip.split_glued_links(glued)
    assert [scrip.category_of(p) for p in pieces] == ['ShadowSocks', 'Vless']


# --------------------------------------------------------------------------
# Filter rules
# --------------------------------------------------------------------------

def test_filter_reason():
    assert scrip.filter_reason('vless://u@a.com#i_love_you') == 'i_love_'
    assert scrip.filter_reason('vless://u@a.com#%25' * 16) == 'percent25'
    assert scrip.filter_reason('vless://u@a.com#' + 'x' * 1600) == 'too_long'
    assert scrip.filter_reason('vless://u@a.com#%2525') == 'double_encoded'
    assert scrip.filter_reason('vless://u@a.com#n') is None


def test_mislabeled_ss_detection():
    uuid = '11112222-3333-4444-5555-666677778888'
    assert scrip.is_mislabeled_ss(f'ss://{uuid}@a.com:443?security=reality') is True
    assert scrip.is_mislabeled_ss(f'ss://{uuid}@a.com:443?encryption=none') is True
    # A real Shadowsocks link must not be misjudged
    assert scrip.is_mislabeled_ss(
        'ss://YWVzLTI1Ni1nY206cGFzcw==@a.com:8388#n') is False
    # Neither a UUID nor vless parameters
    assert scrip.is_mislabeled_ss('ss://user@a.com:443') is False


# --------------------------------------------------------------------------
# Naming
# --------------------------------------------------------------------------

def test_assign_unique_names_is_stable_and_unique():
    def sample():
        return [
            {'type': 'vless', 'server': '1.2.3.4', 'port': 443,
             'uuid': 'b', 'name': '🚀 t.me/ad channel'},
            {'type': 'vless', 'server': '1.2.3.4', 'port': 443,
             'uuid': 'a', 'name': '🇺🇸 US Node'},
            {'type': 'ss', 'server': '5.6.7.8', 'port': 8388,
             'method': 'aes-256-gcm', 'password': 'p', 'name': '123'},
        ]

    nodes = sample()
    scrip.assign_unique_names(nodes)
    names = [node['name'] for node in nodes]
    assert len(set(names)) == len(names)
    assert all('t.me' not in name for name in names)
    assert any(name.startswith('🇺🇸 US-Vless') for name in names)

    # Running the same input again (names come from sources) must give identical results
    again = sample()
    scrip.assign_unique_names(again)
    assert [node['name'] for node in again] == names


def test_country_code_from_flag():
    assert scrip.country_code('🇺🇸 US') == 'US'
    assert scrip.country_code('🇯🇵 Japan') == 'JP'
    assert scrip.country_code('no flag') == ''


# --------------------------------------------------------------------------
# Health filtering policy
# --------------------------------------------------------------------------

def make_nodes(count, proto='vless'):
    return [{'type': proto, 'server': f'10.0.0.{i}', 'port': 443}
            for i in range(count)]


def test_filter_keeps_timeout_drops_refused():
    nodes = make_nodes(100)
    results = {i: ('refused' if i < 10 else
                   ('alive' if i < 60 else 'unknown')) for i in range(100)}
    kept, summary = health.filter_unreachable(nodes, results)
    assert len(kept) == 90
    assert summary['dropped'] == 10
    assert summary['alive'] == 50
    assert summary['unreachable'] == 10
    assert summary['unknown'] == 40


def test_filter_skips_when_too_many_dead():
    """When more than half the addresses are RST, it is more likely a probe environment issue; do not delete all nodes."""
    nodes = make_nodes(100)
    results = {i: ('refused' if i < 70 else 'alive') for i in range(100)}
    kept, summary = health.filter_unreachable(nodes, results)
    assert len(kept) == 100
    assert summary['dropped'] == 0
    assert summary['skipped_reason'] == 'too-many-dead'


def test_filter_skips_when_probe_environment_is_broken():
    nodes = make_nodes(100)
    results = {i: ('alive' if i < 2 else 'unknown') for i in range(100)}
    kept, summary = health.filter_unreachable(nodes, results)
    assert len(kept) == 100
    assert summary['skipped_reason'] == 'probe-unreliable'


def test_filter_skips_for_small_sample():
    nodes = make_nodes(10)
    results = {i: 'refused' for i in range(10)}
    kept, summary = health.filter_unreachable(nodes, results)
    assert len(kept) == 10
    assert summary['skipped_reason'] == 'too-few-nodes'


def test_filter_disabled_keeps_everything(monkeypatch):
    monkeypatch.setattr(health, 'ENABLED', False)
    nodes = make_nodes(100)
    results = {i: 'refused' for i in range(100)}
    kept, summary = health.filter_unreachable(nodes, results)
    assert len(kept) == 100
    assert summary['skipped_reason'] == 'disabled'


def test_summarize_by_protocol():
    nodes = make_nodes(50) + make_nodes(50, 'ss')
    results = {i: 'alive' for i in range(100)}
    summary = health._summarize(nodes, results)
    assert summary['by_protocol']['vless']['alive'] == 50
    assert summary['by_protocol']['ss']['alive'] == 50
    assert summary['alive_ratio'] == 1.0


# --------------------------------------------------------------------------
# Source list and emitted files
# --------------------------------------------------------------------------

def test_load_urls_skips_comments_and_duplicates(tmp_path):
    path = tmp_path / 'urls.txt'
    path.write_text(
        '# this is a comment\n'
        'https://a.com/sub\n'
        '\n'
        'https://b.com/sub  # trailing comment\n'
        'https://a.com/sub\n',
        encoding='utf-8')
    assert scrip.load_urls(str(path)) == ['https://a.com/sub', 'https://b.com/sub']


def test_base64_subscription_round_trip(tmp_path):
    links = {'vless://u@a.com:443#n', 'trojan://p@b.com:443#m'}
    out = tmp_path / 'AllProtocols.b64.txt'
    scrip.write_base64_subscription(str(out), links)

    decoded = base64.b64decode(out.read_text(encoding='utf-8').strip()).decode()
    assert {line for line in decoded.splitlines() if line} == links


def test_collect_nodes_returns_only_parseable_links():
    uuid = '11112222-3333-4444-5555-666677778888'
    good = f'vless://{uuid}@a.com:443#n'
    final = {'Vless': {good, 'vless://broken'}, 'Vmess': set()}
    nodes, skipped, valid = scrip.collect_nodes(final)
    assert len(nodes) == 1
    assert valid == {good}
    assert skipped == {'Vless': 1}


# --------------------------------------------------------------------------
# Low-latency subset
# --------------------------------------------------------------------------

def test_select_fast_nodes_orders_by_bucket_then_name():
    nodes = [
        {'type': 'vless', 'server': 'a', 'port': 443, 'name': 'b'},
        {'type': 'vless', 'server': 'b', 'port': 443, 'name': 'a'},
        {'type': 'vless', 'server': 'c', 'port': 443, 'name': 'c'},
    ]
    latency = {('vless', 'a', '443'): 130, ('vless', 'b', '443'): 120,
               ('vless', 'c', '443'): 250}
    picked = scrip.select_fast_nodes(nodes, latency)
    # 120 and 130 fall in the same bucket (100ms) and sort by name; 250 falls in the next bucket
    assert [node['name'] for node in picked] == ['a', 'b', 'c']


def test_select_fast_nodes_skips_slow_and_unknown():
    nodes = [{'type': 'vless', 'server': 'a', 'port': 443, 'name': 'a'},
             {'type': 'vless', 'server': 'b', 'port': 443, 'name': 'b'},
             {'type': 'vless', 'server': 'c', 'port': 443, 'name': 'c'}]
    latency = {('vless', 'a', '443'): 50, ('vless', 'b', '443'): 5000}
    picked = scrip.select_fast_nodes(nodes, latency, limit=10, max_ms=800)
    assert [node['name'] for node in picked] == ['a']


def test_select_fast_nodes_respects_limit():
    nodes = [{'type': 'ss', 'server': str(i), 'port': 443, 'name': f'n{i}'}
             for i in range(5)]
    latency = {('ss', str(i), '443'): i for i in range(5)}
    assert len(scrip.select_fast_nodes(nodes, latency, limit=2)) == 2


# --------------------------------------------------------------------------
# Region groups
# --------------------------------------------------------------------------

def test_region_groups_skip_small_regions():
    proxies = [{'name': f'🇭🇰 HK-Vless-{i:03d}'} for i in range(1, 51)]
    proxies += [{'name': f'🇺🇸 US-Vless-{i:03d}'} for i in range(1, 11)]
    region_map = {p['name']: ('HK' if 'HK' in p['name'] else 'US')
                  for p in proxies}
    groups = scrip.region_groups(proxies, region_map)
    assert [name for name, _ in groups] == ['🇭🇰 HK']
    assert len(groups[0][1]) == 50


def test_clash_document_groups_only_reference_existing_names():
    proxies = [{'name': f'🇯🇵 JP-Vless-{i:03d}'} for i in range(1, 61)]
    region_map = {p['name']: 'JP' for p in proxies}
    document = scrip.clash_document(proxies, region_map)

    group_names = {group['name'] for group in document['proxy-groups']}
    node_names = {proxy['name'] for proxy in proxies}
    for group in document['proxy-groups']:
        for target in group['proxies']:
            assert (target in node_names or target in group_names
                    or target in ('DIRECT', 'REJECT'))
    assert '🇯🇵 JP' in group_names
    assert '🚀 Proxy' in group_names
    assert document['rules'][-1] == 'MATCH,🐟 Fallback'


def test_clash_document_without_nodes_stays_loadable():
    document = scrip.clash_document([], {})
    assert document['proxies'] == []
    assert [group['name'] for group in document['proxy-groups']] == ['🚀 Proxy', '🐟 Fallback']


# --------------------------------------------------------------------------
# WARP MASQUE static pool
# --------------------------------------------------------------------------

MASQUE_PRIV = base64.b64encode(b'\x30\x82' + b'\x01' * 78).decode()
MASQUE_PUB = base64.b64encode(b'\x30\x59' + b'\x02' * 60).decode()


def masque_proxy(name='WARP-1', **overrides):
    proxy = {'name': name, 'type': 'masque', 'server': '162.159.198.1', 'port': 443,
             'private-key': MASQUE_PRIV, 'public-key': MASQUE_PUB, 'ip': '172.16.0.2',
             'mtu': 1280, 'udp': True, 'remote-dns-resolve': True, 'dns': ['1.1.1.1']}
    proxy.update(overrides)
    return proxy


def test_load_masque_nodes_reads_pool_and_dedupes(tmp_path):
    import yaml
    path = tmp_path / 'proxies.yaml'
    path.write_text(yaml.safe_dump({'proxies': [
        masque_proxy('a'),
        masque_proxy('a-dup'),                                     # same endpoint + credential -> collapse
        masque_proxy('b', sni='zt-masque.cloudflareclient.com'),   # different SNI -> kept
        masque_proxy('c', **{'private-key': 'bad-key'}),           # bad key -> dropped
        {'name': 'v', 'type': 'vless', 'server': '1.2.3.4', 'port': 443},  # non-masque -> ignored
    ]}), encoding='utf-8')
    nodes = scrip.load_masque_nodes(str(path))
    assert [n['name'] for n in nodes] == ['a', 'b']
    assert all(n['type'] == 'masque' for n in nodes)


def test_load_masque_nodes_missing_file_returns_empty(tmp_path):
    assert scrip.load_masque_nodes(str(tmp_path / 'nope.yaml')) == []


def test_masque_nodes_are_not_tcp_probed(monkeypatch):
    """MASQUE is QUIC/UDP only; a TCP probe would drop working nodes, so health.check leaves them unprobed."""
    async def explode(nodes):
        raise AssertionError('masque nodes must not reach the TCP probe')

    monkeypatch.setattr(health, 'ENABLED', True)
    monkeypatch.setattr(health, 'probe_nodes', explode)
    nodes = [{'type': 'masque', 'server': '162.159.198.1', 'port': 443}]
    kept, summary, latency = asyncio.run(health.check(nodes))
    assert kept == nodes
    assert summary['checked'] == 0
    assert summary['probe_skipped'] == 1


def test_masque_nodes_survive_while_stable_nodes_are_probed(monkeypatch):
    probed = []

    async def fake_probe(nodes):
        probed.extend(node['server'] for node in nodes)
        results = {i: 'alive' for i in range(len(nodes))}
        return results, {i: 10 for i in range(len(nodes))}

    monkeypatch.setattr(health, 'ENABLED', True)
    monkeypatch.setattr(health, 'probe_nodes', fake_probe)
    stable = [{'type': 'vless', 'server': '1.2.3.4', 'port': 443}]
    masque = [{'type': 'masque', 'server': '162.159.198.1', 'port': 443}]
    kept, summary, latency = asyncio.run(health.check(stable + masque))
    assert probed == ['1.2.3.4']
    assert {node['type'] for node in kept} == {'vless', 'masque'}
    assert summary['checked'] == 1
    assert summary['probe_skipped'] == 1


def test_sync_masque_rebuilds_masque_folder_deterministically(tmp_path, monkeypatch):
    """`--sync-masque` rebuilds warp-masque/ from pool.yaml only (static output, no scrape involved)."""
    import argparse
    import yaml

    masque_dir = tmp_path / 'warp-masque'
    masque_dir.mkdir()
    pool = masque_dir / 'pool.yaml'
    pool.write_text(yaml.safe_dump({'proxies': [masque_proxy('WARP-1')]}), encoding='utf-8')
    monkeypatch.setattr(scrip, 'MASQUE_DIR', str(masque_dir))
    monkeypatch.setattr(scrip, 'MASQUE_FILE', str(pool))

    asyncio.run(scrip.main(argparse.Namespace(sync_masque=True)))
    for name in ('config.yaml', 'proxies.yaml', 'Masque.txt', 'index.json', 'split/masque-1.yaml'):
        assert (masque_dir / name).exists(), name
    assert 'type: masque' in (masque_dir / 'config.yaml').read_text(encoding='utf-8')
    links = [line for line in (masque_dir / 'Masque.txt').read_text(encoding='utf-8').splitlines()
             if line.strip()]
    assert len(links) == 1 and links[0].startswith('masque://')
    generated = ('config.yaml', 'proxies.yaml', 'Masque.txt', 'split/masque-1.yaml')
    first = {name: (masque_dir / name).read_bytes() for name in generated}

    asyncio.run(scrip.main(argparse.Namespace(sync_masque=True)))
    for name in generated:
        assert (masque_dir / name).read_bytes() == first[name], name


def test_count_masque_nodes_is_read_only(tmp_path, monkeypatch):
    import json as _json

    masque_dir = tmp_path / 'warp-masque'
    masque_dir.mkdir()
    (masque_dir / 'index.json').write_text(_json.dumps({'nodes': 7}), encoding='utf-8')
    monkeypatch.setattr(scrip, 'MASQUE_DIR', str(masque_dir))
    assert scrip.count_masque_nodes() == 7