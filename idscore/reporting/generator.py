"""Summarize alerts over a requested time range."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TypeVar

from idscore.alerting.repository import AlertRepository
from idscore.alerting.severity import SEVERITIES
from idscore.models.event import UNKNOWN_APP_PROTOCOL

DEFAULT_TOP_N = 10
SECONDS_PER_HOUR = 3600
_RankKey = TypeVar("_RankKey", int, str)


@dataclass(frozen=True)
class AlertReport:
    """Alert statistics for a half-open range of Unix timestamps."""

    from_time: float
    to_time: float
    total_alerts: int
    total_count: int
    severity_counts: dict[str, int]
    top_sids: list[tuple[int, int]] = field(default_factory=list)
    top_classtypes: list[tuple[str, int]] = field(default_factory=list)
    top_src_ips: list[tuple[str, int]] = field(default_factory=list)
    top_dst_ips: list[tuple[str, int]] = field(default_factory=list)
    transport_protocol_counts: dict[str, int] = field(default_factory=dict)
    application_protocol_counts: dict[str, int] = field(default_factory=dict)
    alerts_per_hour: dict[int, int] = field(default_factory=dict)


def _top_n(keys: Iterable[_RankKey], limit: int) -> list[tuple[_RankKey, int]]:
    counts = Counter(keys)
    return sorted(counts.items(), key=lambda entry: (-entry[1], entry[0]))[:limit]


def generate_report(
    repository: AlertRepository,
    *,
    from_time: float,
    to_time: float,
    top_n: int = DEFAULT_TOP_N,
) -> AlertReport:
    """Summarize groups whose first_seen is within [from_time, to_time)."""
    if isinstance(top_n, bool) or not isinstance(top_n, int) or top_n <= 0:
        raise ValueError("top_n must be a positive integer")

    alerts = repository.query(from_time=from_time, to_time=to_time)
    severity_counts = dict.fromkeys(SEVERITIES, 0)
    transport_counts: Counter[str] = Counter()
    application_counts: Counter[str] = Counter()
    hourly_counts: Counter[int] = Counter()
    total_count = 0
    for alert in alerts:
        severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1
        transport_counts[alert.protocol or UNKNOWN_APP_PROTOCOL] += 1
        application_counts[alert.application_protocol or UNKNOWN_APP_PROTOCOL] += 1
        hour_start = int(alert.first_seen // SECONDS_PER_HOUR) * SECONDS_PER_HOUR
        hourly_counts[hour_start] += 1
        total_count += alert.count

    return AlertReport(
        from_time=from_time,
        to_time=to_time,
        total_alerts=len(alerts),
        total_count=total_count,
        severity_counts=severity_counts,
        top_sids=_top_n((alert.sid for alert in alerts), top_n),
        top_classtypes=_top_n(
            (alert.classtype for alert in alerts if alert.classtype is not None), top_n,
        ),
        top_src_ips=_top_n((alert.src_ip for alert in alerts), top_n),
        top_dst_ips=_top_n((alert.dst_ip for alert in alerts), top_n),
        transport_protocol_counts=dict(sorted(transport_counts.items())),
        application_protocol_counts=dict(sorted(application_counts.items())),
        alerts_per_hour=dict(sorted(hourly_counts.items())),
    )
