"""Node connectivity probe: a light cleanup pass over the final configs, removing
addresses that are confirmed unreachable.

Only a **TCP connection** is made, no TLS handshake, because for REALITY /
self-signed certificate / uTLS fingerprint nodes the handshake result has no
necessary relation to "whether it works" (a REALITY server actively rejects a
ClientHello with the wrong fingerprint while normal clients connect fine). Whether
TCP is reachable is the only fact that can be decided with one handshake.

Three verdicts:
  alive   connection succeeded (handshake time is recorded for the low-latency subset);
  refused port refused (RST) or DNS resolution failed -- such addresses are definitely dead;
  unknown timeout / network unreachable -- possibly a local firewall or probe environment
          issue, so keep them.

Only refused nodes are dropped, with two safeguards:
  * if the dead-node ratio exceeds MAX_DROP_RATIO, the probe environment is deemed
    abnormal (e.g. CI egress is rate-limited) and the whole batch is kept, numbers only;
  * if the sample size is below MIN_SAMPLE, no dropping happens.
"""

import asyncio
import json
import logging
import os
import socket
import time
from datetime import datetime

import pytz

DEFAULT_TIMEOUT = float(os.environ.get('HEALTH_TIMEOUT', '3'))
DEFAULT_CONCURRENCY = int(os.environ.get('HEALTH_CONCURRENCY', '100'))

# If the dead-node ratio exceeds this value, assume the probe environment is
# faulty and do not drop anything.
MAX_DROP_RATIO = float(os.environ.get('HEALTH_MAX_DROP_RATIO', '0.5'))
# If the alive ratio is below this value, likewise deem the probe environment
# untrustworthy (e.g. egress blocked or rate-limited); neither drop nodes nor
# show this percentage publicly.
MIN_ALIVE_RATIO = float(os.environ.get('HEALTH_MIN_ALIVE_RATIO', '0.1'))
# With too few samples the percentage is meaningless, so do not drop.
MIN_SAMPLE = 50

ENABLED = os.environ.get('HEALTH_CHECK', '1').lower() not in ('0', 'false', 'no', 'off')

_ALIVE, _REFUSED, _UNKNOWN = 'alive', 'refused', 'unknown'


def _skip_probe(node):
    """MASQUE tunnels over QUIC/UDP; a TCP handshake says nothing about it, so never probe or drop it here."""
    return str(node.get('type') or '').lower() == 'masque'


def endpoint_key(node):
    """The physical endpoint of a node. Multiple credentials on the same server:port share one probe result."""
    return (str(node.get('type') or ''), str(node.get('server') or ''),
            str(node.get('port') or ''))


async def _probe(host, port, timeout):
    """Return (verdict, handshake milliseconds). Milliseconds are 0 on failure."""
    start = time.monotonic()
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout)
    except asyncio.TimeoutError:
        return _UNKNOWN, 0
    except (ConnectionRefusedError, ConnectionResetError, ConnectionAbortedError):
        return _REFUSED, 0
    except socket.gaierror:
        # The domain does not resolve at all, so this node is definitely dead.
        return _REFUSED, 0
    except (OSError, ValueError):
        # Network unreachable, invalid arguments, etc.: cannot judge the node itself.
        return _UNKNOWN, 0
    elapsed = int((time.monotonic() - start) * 1000)
    writer.close()
    try:
        await writer.wait_closed()
    except (OSError, AttributeError):
        pass
    return _ALIVE, elapsed


async def probe_nodes(nodes, timeout=DEFAULT_TIMEOUT,
                      concurrency=DEFAULT_CONCURRENCY):
    """Probe nodes concurrently.

    Returns (results, latency):
      results  {index: verdict}, indices match the input list;
      latency  {endpoint_key: milliseconds}, only endpoints that connected.
    """
    semaphore = asyncio.Semaphore(max(1, concurrency))
    results = {}
    latency = {}

    async def worker(index, node):
        async with semaphore:
            try:
                status, elapsed = await _probe(str(node.get('server')),
                                               int(node.get('port')), timeout)
            except Exception as e:
                # No single node should affect the whole probe batch (IDN domains, extreme ports, etc.).
                logging.debug(f"Probe failed for {node.get('server')}:{node.get('port')}: {e}")
                status, elapsed = _UNKNOWN, 0
            results[index] = status
            if status == _ALIVE:
                latency[endpoint_key(node)] = elapsed

    await asyncio.gather(*(worker(i, node) for i, node in enumerate(nodes)))
    return results, latency


def _summarize(nodes, results):
    by_protocol = {}
    for index, node in enumerate(nodes):
        bucket = by_protocol.setdefault(
            node['type'], {'checked': 0, _ALIVE: 0, _REFUSED: 0, _UNKNOWN: 0})
        bucket['checked'] += 1
        bucket[results.get(index, _UNKNOWN)] += 1

    alive = sum(1 for value in results.values() if value == _ALIVE)
    refused = sum(1 for value in results.values() if value == _REFUSED)
    checked = len(nodes)
    return {
        'checked': checked,
        'alive': alive,
        'unreachable': refused,
        'unknown': checked - alive - refused,
        'alive_ratio': round(alive / checked, 4) if checked else 0,
        'by_protocol': by_protocol,
    }


def filter_unreachable(nodes, results):
    """Select nodes to keep based on probe results; return (kept list, summary dict)."""
    summary = _summarize(nodes, results)
    checked = summary['checked']
    refused = summary['unreachable']

    if not ENABLED:
        summary['dropped'] = 0
        summary['skipped_reason'] = 'disabled'
        return list(nodes), summary

    if checked < MIN_SAMPLE:
        summary['dropped'] = 0
        summary['skipped_reason'] = 'too-few-nodes'
        return list(nodes), summary

    if summary['alive_ratio'] < MIN_ALIVE_RATIO:
        # Not a single one connects, meaning this machine's outbound TCP to
        # overseas is itself blocked (CI runs on a domestic network, or egress is
        # rate-limited). Dropping anything here would treat an environment issue
        # as a node issue; keep the whole batch and do not show the percentage in README.
        logging.warning(
            f"Health probe: only {summary['alive']}/{checked} nodes reachable "
            f"({summary['alive_ratio']:.1%}, below {MIN_ALIVE_RATIO:.0%}); "
            f"probe environment deemed untrustworthy, no nodes dropped this run")
        summary['dropped'] = 0
        summary['skipped_reason'] = 'probe-unreliable'
        return list(nodes), summary

    if refused / checked > MAX_DROP_RATIO:
        # More than half the nodes RST: this is more likely the probe environment
        # (CI egress, local network) being rate-limited than all upstream sources
        # suddenly shutting down. Keep everything, record numbers only.
        logging.warning(
            f"Health probe: {refused}/{checked} nodes refused connections ({refused / checked:.0%}), "
            f"above the {MAX_DROP_RATIO:.0%} threshold; probe environment deemed abnormal, no nodes dropped this run")
        summary['dropped'] = 0
        summary['skipped_reason'] = 'too-many-dead'
        return list(nodes), summary

    kept = [node for index, node in enumerate(nodes)
            if results.get(index) != _REFUSED]
    summary['dropped'] = len(nodes) - len(kept)
    return kept, summary


def save_status(summary, path):
    payload = {
        'updated_at': datetime.now(pytz.timezone('Asia/Shanghai')).strftime('%Y-%m-%d %H:%M:%S'),
        'enabled': ENABLED,
        'method': 'tcp-connect',
        'timeout_seconds': DEFAULT_TIMEOUT,
    }
    payload.update(summary)
    payload['by_protocol'] = {
        proto: {
            'checked': value['checked'],
            'alive': value[_ALIVE],
            'unreachable': value[_REFUSED],
            'unknown': value[_UNKNOWN],
        }
        for proto, value in sorted(summary.get('by_protocol', {}).items())
    }
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            json.dump(payload, f, ensure_ascii=False, indent=2, sort_keys=False)
            f.write('\n')
        logging.info(f"Saved health status to {path}")
    except OSError as e:
        logging.error(f"Failed to write {path}: {e}")
    return payload


async def check(nodes):
    """Probe and return (kept nodes, summary, latency map). Returns input unchanged when disabled."""
    if not ENABLED:
        logging.info("Health probe disabled via HEALTH_CHECK=0, skipping")
        return list(nodes), {'checked': len(nodes), 'alive': 0,
                             'unreachable': 0, 'unknown': 0,
                             'alive_ratio': 0, 'dropped': 0,
                             'skipped_reason': 'disabled'}, {}

    if not nodes:
        return [], {'checked': 0, 'alive': 0, 'unreachable': 0,
                    'unknown': 0, 'alive_ratio': 0, 'dropped': 0}, {}

    skipped = [node for node in nodes if _skip_probe(node)]
    probeable = [node for node in nodes if not _skip_probe(node)]
    if not probeable:
        return list(nodes), {'checked': 0, 'alive': 0, 'unreachable': 0,
                             'unknown': 0, 'alive_ratio': 0, 'dropped': 0,
                             'probe_skipped': len(skipped)}, {}

    logging.info(f"Health probe: {len(nodes)} nodes, timeout {DEFAULT_TIMEOUT:g}s, "
                 f"concurrency {DEFAULT_CONCURRENCY}")
    results, latency = await probe_nodes(probeable)
    kept, summary = filter_unreachable(probeable, results)
    if skipped:
        summary['probe_skipped'] = len(skipped)
    logging.info(
        f"Health probe results: alive {summary['alive']}, refused {summary['unreachable']}, "
        f"no response {summary['unknown']}, alive ratio {summary['alive_ratio']:.1%}, "
        f"dropped {summary['dropped']}")
    return kept + skipped, summary, latency