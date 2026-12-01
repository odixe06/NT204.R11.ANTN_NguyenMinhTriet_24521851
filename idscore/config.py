# file này chứa config loader, đọc các giá trị config 
import copy
import logging
from collections.abc import Callable
from ipaddress import ip_network
from pathlib import Path
from sys import float_info
from typing import Any

import yaml

from idscore.alerting.severity import DEFAULT_SEVERITY, SEVERITIES, normalize_severity
from idscore.models.rule import RULE_PROTO_TCP, RULE_PROTO_UDP
from idscore.reporting.generator import DEFAULT_TOP_N

logger = logging.getLogger(__name__)

POLICY_KEEP = "keep"
POLICY_DROP = "drop"
POLICIES = (POLICY_KEEP, POLICY_DROP)

# giá trị mặc định nếu thiếu key/không có file yaml
DEFAULTS: dict[str, Any] = {
    "parser": {
        "max_body_bytes": 65536,
    },
    "flow": {
        "tcp_idle_timeout": 120,
        "udp_idle_timeout": 30,
    },
    "preprocess": {
        "invalid_policy": POLICY_KEEP,
        "unsupported_policy": POLICY_KEEP,
    },
    "detection": {
        "rule_files": ["rules/local.rules"],
        "disabled_files": [],
        "disabled_sids": [],
    },
    "alert": {
        "enabled": False,
        "priority_map": None,
        "fallback_severity": DEFAULT_SEVERITY,
        "minimum_severity": SEVERITIES[0],
        "suppressed_sids": [],
        "suppressed_src_ips": [],
        "suppressed_dst_ips": [],
        "suppressed_protocols": [],
        "suppressed_application_protocols": [],
        "aggregation": {
            "enabled": True,
            "window_seconds": 60,
        },
        "storage": {
            "type": "sqlite",
            "path": "logs/alerts.sqlite3",
        },
        "console_output": False,
    },
    "report": {
        "top_n": DEFAULT_TOP_N,
    },
}


# đọc file YAML để điền vào dict các giá trị
class ConfigError(Exception):
    pass


def _is_positive_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and value > 0
    )


def _is_finite_positive_number(value: Any) -> bool:
    return _is_positive_number(value) and value <= float_info.max


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_policy(value: Any) -> bool:
    return isinstance(value, str) and value in POLICIES


# danh sách rỗng vẫn hợp lệ, IDS vẫn chạy được khi không có detection
def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(
        isinstance(item, str) and item.strip() for item in value
    )


def _is_positive_int_list(value: Any) -> bool:
    return isinstance(value, list) and all(_is_positive_int(item) for item in value)


# cùng cách đọc với AlertManager: IP đơn là /32 hoặc /128, CIDR có bit host bị từ chối
def _is_network_list(value: Any) -> bool:
    if not _is_str_list(value):
        return False
    try:
        for item in value:
            ip_network(item.strip())
    except ValueError:
        return False
    return True


def _is_transport_list(value: Any) -> bool:
    return _is_str_list(value) and all(
        item.strip().upper() in (RULE_PROTO_TCP, RULE_PROTO_UDP) for item in value
    )


def _is_severity(value: Any) -> bool:
    try:
        normalize_severity(value)
    except ValueError:
        return False
    return True


def _is_priority_map(value: Any) -> bool:
    return value is None or (
        isinstance(value, dict)
        and all(
            _is_positive_int(priority) and _is_severity(severity)
            for priority, severity in value.items()
        )
    )


POLICY_EXPECTED = f"'{POLICY_KEEP}' or '{POLICY_DROP}'"
SEVERITY_EXPECTED = "one of " + ", ".join(SEVERITIES)
NETWORK_LIST_EXPECTED = "a list of IP addresses or CIDR networks without host bits"

VALIDATORS: dict[str, tuple[Callable[[Any], bool], str]] = {
    "parser.max_body_bytes": (_is_positive_int, "an integer greater than 0"),
    "flow.tcp_idle_timeout": (_is_positive_number, "a number greater than 0"),
    "flow.udp_idle_timeout": (_is_positive_number, "a number greater than 0"),
    "preprocess.invalid_policy": (_is_policy, POLICY_EXPECTED),
    "preprocess.unsupported_policy": (_is_policy, POLICY_EXPECTED),
    "detection.rule_files": (_is_str_list, "a list of non-empty strings"),
    "detection.disabled_files": (_is_str_list, "a list of non-empty strings"),
    "detection.disabled_sids": (_is_positive_int_list, "a list of integers greater than 0"),
    "alert.enabled": (lambda value: isinstance(value, bool), "a boolean"),
    "alert.priority_map": (
        _is_priority_map, "null or a mapping of positive integer priorities to severity labels",
    ),
    "alert.fallback_severity": (_is_severity, SEVERITY_EXPECTED),
    "alert.minimum_severity": (_is_severity, SEVERITY_EXPECTED),
    "alert.suppressed_sids": (_is_positive_int_list, "a list of integers greater than 0"),
    "alert.suppressed_src_ips": (_is_network_list, NETWORK_LIST_EXPECTED),
    "alert.suppressed_dst_ips": (_is_network_list, NETWORK_LIST_EXPECTED),
    "alert.suppressed_protocols": (_is_transport_list, "a list containing only TCP or UDP"),
    "alert.suppressed_application_protocols": (_is_str_list, "a list of non-empty strings"),
    "alert.aggregation.enabled": (lambda value: isinstance(value, bool), "a boolean"),
    "alert.aggregation.window_seconds": (_is_finite_positive_number, "a finite number greater than 0"),
    "alert.storage.type": (lambda value: value == "sqlite", "'sqlite'"),
    "alert.storage.path": (
        lambda value: isinstance(value, str) and bool(value.strip()) and "\x00" not in value,
        "a non-empty file path without NUL characters",
    ),
    "alert.console_output": (lambda value: isinstance(value, bool), "a boolean"),
    "report.top_n": (_is_positive_int, "an integer greater than 0"),
}


def merge_config(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = merge_config(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _warn_unknown_keys(
    user: dict[str, Any], known: dict[str, Any], source: Path, prefix: str = ""
) -> None:
    for key, value in user.items():
        path = f"{prefix}{key}"
        if key not in known:
            logger.warning("Unknown config key '%s' in '%s' is ignored", path, source)
        elif isinstance(known[key], dict) and isinstance(value, dict):
            _warn_unknown_keys(value, known[key], source, f"{path}.")


def validate_config(config: dict[str, Any], source: Path) -> None:
    for path, (check, expected) in VALIDATORS.items():
        *groups, key = path.split(".")
        section = config
        for depth, group in enumerate(groups, start=1):
            section = section.get(group)
            if not isinstance(section, dict):
                group_path = ".".join(groups[:depth])
                raise ConfigError(
                    f"Invalid config in '{source}': '{group_path}' must be a mapping"
                )
        value = section.get(key)
        if not check(value):
            raise ConfigError(
                f"Invalid config in '{source}': '{path}' must be {expected}, "
                f"got {value!r}"
            )


def load_config(path: str | Path) -> dict[str, Any]:
    config_path = Path(path)

    try:
        with config_path.open(encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except FileNotFoundError:
        logger.warning(
            "Config file '%s' not found, using default configuration", config_path
        )
        return copy.deepcopy(DEFAULTS)
    except yaml.YAMLError as error:
        raise ConfigError(f"Invalid YAML in '{config_path}': {error}") from error
    except (OSError, UnicodeDecodeError) as error:
        raise ConfigError(f"Cannot read config '{config_path}': {error}") from error

    if data is None:
        return copy.deepcopy(DEFAULTS)
    if not isinstance(data, dict):
        raise ConfigError(
            f"Invalid config in '{config_path}': top level must be a mapping"
        )

    _warn_unknown_keys(data, DEFAULTS, config_path)
    config = merge_config(DEFAULTS, data)
    validate_config(config, config_path)
    return config
