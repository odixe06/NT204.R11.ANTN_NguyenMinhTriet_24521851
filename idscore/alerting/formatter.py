"""Format saved alerts for console output."""

from idscore.models.alert import Alert


def _format_endpoint(address: str, port: int | None) -> str:
    if port is None:
        return address
    if ":" in address:
        return f"[{address}]:{port}"
    return f"{address}:{port}"


def format_alert(alert: Alert) -> str:
    """Return a single console line for a saved alert."""
    source = _format_endpoint(alert.src_ip, alert.src_port)
    destination = _format_endpoint(alert.dst_ip, alert.dst_port)
    return (
        f"Alert {alert.alert_id} [{alert.severity}] sid={alert.sid} "
        f"{alert.protocol} {source} -> {destination} "
        f"count={alert.count} last_seen={alert.last_seen} msg={alert.msg!r}"
    )
