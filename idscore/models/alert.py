"""Cảnh báo dùng chung cho Alert Manager, kho lưu trữ và báo cáo."""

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
        """Trả record đầy đủ field để ghi và đọc lại cảnh báo."""
        return asdict(self)
