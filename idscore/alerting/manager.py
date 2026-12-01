"""Kiểm tra Detection Event trước khi tạo cảnh báo."""

import math
from ipaddress import ip_address

from idscore.models.detection import DetectionEvent
from idscore.models.rule import RULE_PROTO_TCP, RULE_PROTO_UDP


def validate_detection(event: DetectionEvent) -> str | None:
    """Trả lý do từ chối đầu tiên, hoặc None nếu event hợp lệ."""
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
