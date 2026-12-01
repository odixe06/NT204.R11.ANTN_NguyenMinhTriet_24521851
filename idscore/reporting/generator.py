"""Summarize alerts over a requested time range."""

from dataclasses import dataclass

from idscore.alerting.repository import AlertRepository
from idscore.alerting.severity import SEVERITIES


@dataclass(frozen=True)
class AlertReport:
    """Alert statistics for a half-open range of Unix timestamps."""

    from_time: float
    to_time: float
    total_alerts: int
    total_count: int
    severity_counts: dict[str, int]


def generate_report(
    repository: AlertRepository, *, from_time: float, to_time: float,
) -> AlertReport:
    """Summarize groups whose first_seen is within [from_time, to_time)."""
    alerts = repository.query(from_time=from_time, to_time=to_time)
    severity_counts = dict.fromkeys(SEVERITIES, 0)
    total_count = 0
    for alert in alerts:
        severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1
        total_count += alert.count

    return AlertReport(
        from_time=from_time,
        to_time=to_time,
        total_alerts=len(alerts),
        total_count=total_count,
        severity_counts=severity_counts,
    )
