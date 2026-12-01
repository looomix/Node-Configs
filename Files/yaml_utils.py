"""YAML 输出与「裸标量」检测的公共实现。

PyYAML 按 YAML 1.1 决定是否给字符串加引号，而 mihomo 按 YAML 1.2 解析：
`short-id: 08` 在 1.1 里是字符串、在 1.2 里是整数 8，客户端解码十六进制失败后
会拒绝加载整份配置。生成端（scrip）与校验端（check_config）必须用同一套判定，
否则会出现「生成的没问题、自检却报错」的错觉，所以放在这里共用。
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
    """字符串一律安全输出，避免被读成数字/布尔。"""


def _represent_str(dumper, data):
    style = '"' if RISKY_SCALAR.match(data) or data != data.strip() else None
    return dumper.represent_scalar('tag:yaml.org,2002:str', data, style=style)


ConfigDumper.add_representer(str, _represent_str)


def dump_yaml(document, path, header=''):
    """写出 YAML，可选文件头注释。"""
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        if header:
            f.write(header)
        yaml.dump(document, f, Dumper=ConfigDumper, allow_unicode=True,
                  sort_keys=False, default_flow_style=False, width=4096)
