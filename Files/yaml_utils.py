"""Shared implementation of YAML output and "bare scalar" detection.

PyYAML decides whether to quote a string according to YAML 1.1, while mihomo
parses YAML 1.2: `short-id: 08` is a string in 1.1 but the integer 8 in 1.2, and
the client rejects the whole config after failing to decode the hex value. The
generator (scrip) and the validator (check_config) must use the same rule, or one
gets the illusion that "generated fine but rejected by the self-check", so it
lives here and is shared.
"""

import re

import yaml

RISKY_SCALAR = re.compile(
    r'^(?:'
    r'[-+]?(?:\d[\d_]*(?:\.[\d_]*)?|\.[\d_]+)(?:[eE][-+]?\d+)?'
    r'|y|n|yes|no|true|false|on|off|null|none|~'
    r')$',
    re.IGNORECASE,
)


class ConfigDumper(yaml.SafeDumper):
    """Always emit strings safely so they are not read back as numbers/booleans."""


def _represent_str(dumper, data):
    style = '"' if RISKY_SCALAR.match(data) or data != data.strip() else None
    return dumper.represent_scalar('tag:yaml.org,2002:str', data, style=style)


ConfigDumper.add_representer(str, _represent_str)


def dump_yaml(document, path, header=''):
    """Write YAML with an optional header comment."""
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        if header:
            f.write(header)
        yaml.dump(document, f, Dumper=ConfigDumper, allow_unicode=True,
                  sort_keys=False, default_flow_style=False, width=4096)