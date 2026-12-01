"""Turn detection events into filtered and persisted alerts."""

import math
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from typing import Literal
from uuid import uuid4

from idscore.alerting.repository import AlertRepository
from idscore.alerting.severity import (
    DEFAULT_SEVERITY,
    SEVERITIES,
    normalize_severity,
    severity_for_priority,
)
from idscore.models.alert import Alert
from idscore.models.detection import DetectionEvent
from idscore.models.rule import RULE_PROTO_TCP, RULE_PROTO_UDP


def validate_detection(event: DetectionEvent) -> str | None:
    """Return the first rejection reason, or None if the event is valid."""
    if not isinstance(event, DetectionEvent):
        return "event: expected a DetectionEvent"

    if isinstance(event.sid, bool) or not isinstance(event.sid, int) or event.sid <= 0:
        return "sid: expected a positive integer"
    if not isinstance(event.msg, str) or not event.msg.strip():
        return "msg: expected a non-empty string"

    timestamp = event.timestamp
    if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)):
        return "timestamp: expected a finite non-negative number"
    try:
        if timestamp < 0 or not math.isfinite(timestamp):
            return "timestamp: expected a finite non-negative number"
    except OverflowError:
        return "timestamp: expected a finite non-negative number"

    for field in ("src_ip", "dst_ip"):
        value = getattr(event, field)
        if not isinstance(value, str) or not value.strip():
            return f"{field}: expected an IP address"
        try:
            ip_address(value.strip())
        except ValueError:
            return f"{field}: invalid IP address"

    protocol = event.protocol
    if not isinstance(protocol, str) or protocol.strip().upper() not in (
        RULE_PROTO_TCP, RULE_PROTO_UDP,
    ):
        return "protocol: expected TCP or UDP"

    for field in ("src_port", "dst_port"):
        port = getattr(event, field)
        if port is not None and (
            isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535
        ):
            return f"{field}: expected an integer from 0 to 65535"

    priority = event.priority
    if priority is not None and (
        isinstance(priority, bool) or not isinstance(priority, int) or priority <= 0
    ):
        return "priority: expected a positive integer"

    for field in ("application_protocol", "flow_id", "classtype"):
        value = getattr(event, field)
        if value is not None and (not isinstance(value, str) or not value.strip()):
            return f"{field}: expected a non-empty string"
    return None


def build_alert(
    event: DetectionEvent,
    *,
    priority_map: Mapping[int, str] | None = None,
    fallback_severity: str = DEFAULT_SEVERITY,
) -> tuple[Alert | None, str | None]:
    """Return a normalized alert or the reason the event was rejected."""
    reason = validate_detection(event)
    if reason is not None:
        return None, reason

    assert event.src_ip is not None and event.dst_ip is not None and event.protocol is not None
    severity = severity_for_priority(event.priority, priority_map, fallback=fallback_severity)
    timestamp = float(event.timestamp)
    application_protocol = event.application_protocol
    alert = Alert(
        alert_id=str(uuid4()),
        sid=event.sid,
        msg=event.msg.strip(),
        severity=severity,
        timestamp=timestamp,
        src_ip=str(ip_address(event.src_ip.strip())),
        dst_ip=str(ip_address(event.dst_ip.strip())),
        protocol=event.protocol.strip().upper(),
        first_seen=timestamp,
        last_seen=timestamp,
        src_port=event.src_port,
        dst_port=event.dst_port,
        application_protocol=application_protocol.strip().upper() if application_protocol is not None else None,
        flow_id=event.flow_id.strip() if event.flow_id is not None else None,
        classtype=event.classtype.strip() if event.classtype is not None else None,
    )
    return alert, None


def filter_alert(
    alert: Alert,
    *,
    minimum_severity: str = SEVERITIES[0],
    suppressed_sids: Collection[int] = (),
    suppressed_src_networks: Collection[IPv4Network | IPv6Network] = (),
    suppressed_dst_networks: Collection[IPv4Network | IPv6Network] = (),
    suppressed_protocols: Collection[str] = (),
    suppressed_application_protocols: Collection[str] = (),
) -> str | None:
    """Return the filter reason, or None if the alert passes.

    Protocol labels must be uppercase, as in a normalized alert.
    """
    minimum = normalize_severity(minimum_severity)
    if alert.sid in suppressed_sids:
        return f"sid: {alert.sid} is suppressed"

    for field, networks in (
        ("src_ip", suppressed_src_networks),
        ("dst_ip", suppressed_dst_networks),
    ):
        if not networks:
            continue
        address = ip_address(getattr(alert, field))
        for network in networks:
            # An address of the other IP version is never in the network.
            if address in network:
                return f"{field}: {address} is suppressed by {network}"

    if alert.protocol in suppressed_protocols:
        return f"protocol: {alert.protocol} is suppressed"
    if (
        alert.application_protocol is not None
        and alert.application_protocol in suppressed_application_protocols
    ):
        return f"application_protocol: {alert.application_protocol} is suppressed"

    severity = normalize_severity(alert.severity)
    if SEVERITIES.index(severity) < SEVERITIES.index(minimum):
        return f"severity: {severity} is below minimum {minimum}"
    return None


@dataclass(frozen=True)
class AlertResult:
    """The stored alert or the reason a detection did not produce one."""

    status: Literal["stored", "filtered", "rejected"]
    alert: Alert | None = None
    reason: str | None = None


class AlertManager:
    """Apply alert policy and persist accepted detection events."""

    def __init__(
        self,
        repository: AlertRepository,
        *,
        priority_map: Mapping[int, str] | None = None,
        fallback_severity: str = DEFAULT_SEVERITY,
        minimum_severity: str = SEVERITIES[0],
        suppressed_sids: Collection[int] = (),
        suppressed_src_ips: Collection[str] = (),
        suppressed_dst_ips: Collection[str] = (),
        suppressed_protocols: Collection[str] = (),
        suppressed_application_protocols: Collection[str] = (),
        window_seconds: float | None = None,
    ) -> None:
        """Raise ValueError for an IP entry that is not an address or CIDR network."""
        self._repository = repository
        self._priority_map = dict(priority_map) if priority_map is not None else None
        self._fallback_severity = fallback_severity
        self._minimum_severity = minimum_severity
        self._suppressed_sids = frozenset(suppressed_sids)
        # A single address becomes a /32 or /128 network.
        self._suppressed_src_networks = tuple(
            ip_network(value.strip()) for value in suppressed_src_ips
        )
        self._suppressed_dst_networks = tuple(
            ip_network(value.strip()) for value in suppressed_dst_ips
        )
        self._suppressed_protocols = frozenset(
            value.strip().upper() for value in suppressed_protocols
        )
        self._suppressed_application_protocols = frozenset(
            value.strip().upper() for value in suppressed_application_protocols
        )
        self._window_seconds = window_seconds

    def process(self, event: DetectionEvent) -> AlertResult:
        """Validate and filter a detection before saving or aggregating its alert."""
        alert, reason = build_alert(
            event, priority_map=self._priority_map, fallback_severity=self._fallback_severity,
        )
        if alert is None:
            return AlertResult(status="rejected", reason=reason)

        reason = filter_alert(
            alert,
            minimum_severity=self._minimum_severity,
            suppressed_sids=self._suppressed_sids,
            suppressed_src_networks=self._suppressed_src_networks,
            suppressed_dst_networks=self._suppressed_dst_networks,
            suppressed_protocols=self._suppressed_protocols,
            suppressed_application_protocols=self._suppressed_application_protocols,
        )
        if reason is not None:
            return AlertResult(status="filtered", reason=reason)

        stored = self._repository.save_or_aggregate(alert, window_seconds=self._window_seconds)
        return AlertResult(status="stored", alert=stored)
