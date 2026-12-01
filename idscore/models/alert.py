"""Alert record shared by the manager, repository, and reporting modules."""

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Alert:
    alert_id: str
    sid: int
    msg: str
    severity: str
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    first_seen: float
    last_seen: float

    src_port: int | None = None
    dst_port: int | None = None
    application_protocol: str | None = None
    flow_id: str | None = None
    classtype: str | None = None
    count: int = 1

    def to_dict(self) -> dict[str, str | int | float | None]:
        """Return all fields needed to store and reload the alert."""
        return asdict(self)
