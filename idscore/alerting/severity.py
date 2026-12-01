"""Các mức severity và ánh xạ tập trung từ priority của rule."""

from collections.abc import Mapping

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
DEFAULT_SEVERITY = "LOW"
DEFAULT_PRIORITY_MAP = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}


def normalize_severity(severity: str) -> str:
    """Chuẩn hóa nhãn về một trong các mức severity được hỗ trợ."""
    if isinstance(severity, str):
        normalized = severity.strip().upper()
        if normalized in SEVERITIES:
            return normalized
    raise ValueError(f"Invalid alert severity {severity!r}")


def severity_for_priority(
    priority: int | None,
    mapping: Mapping[int, str] | None = None,
    *,
    fallback: str = DEFAULT_SEVERITY,
) -> str:
    """Ánh xạ priority đã kiểm tra, dùng fallback nếu thiếu priority hoặc khóa."""
    priority_map = DEFAULT_PRIORITY_MAP if mapping is None else mapping
    severity = fallback if priority is None else priority_map.get(priority, fallback)
    return normalize_severity(severity)
