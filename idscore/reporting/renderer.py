"""Render alert reports for output."""

import json
from dataclasses import asdict
from datetime import UTC, datetime

from idscore.reporting.generator import AlertReport


def render_json(report: AlertReport) -> str:
    """Serialize the report and all its statistics as JSON."""
    return json.dumps(asdict(report), ensure_ascii=False, indent=2, allow_nan=False)


def _format_utc(timestamp: float) -> str:
    try:
        return datetime.fromtimestamp(timestamp, UTC).isoformat().replace("+00:00", "Z")
    except (ValueError, OverflowError, OSError):
        return f"{timestamp} (Unix seconds)"


def render_text(report: AlertReport) -> str:
    """Render the report as readable text with UTC timestamps."""
    start = _format_utc(report.from_time)
    end = _format_utc(report.to_time)
    lines = [
        "IDS SECURITY REPORT",
        f"Period (UTC): [{start}, {end})",
        f"Total alerts: {report.total_alerts}",
        f"Total detections represented: {report.total_count}",
    ]
    for title, counts in (
        ("Severity counts", report.severity_counts.items()),
        ("Top rule SIDs", report.top_sids),
        ("Top classification types", report.top_classtypes),
        ("Top source IPs", report.top_src_ips),
        ("Top destination IPs", report.top_dst_ips),
        ("Transport protocol counts", report.transport_protocol_counts.items()),
        ("Application protocol counts", report.application_protocol_counts.items()),
        (
            "Alerts per hour (UTC)",
            [(_format_utc(hour), count) for hour, count in report.alerts_per_hour.items()],
        ),
    ):
        lines.extend(("", title))
        lines.extend([f"  {key}: {count}" for key, count in counts] or ["  No data"])
    return "\n".join(lines)
