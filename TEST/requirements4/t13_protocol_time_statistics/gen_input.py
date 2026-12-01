"""Tạo các nhóm alert quanh biên giờ UTC và có giao thức chưa xác định."""

import json
from pathlib import Path

OUTPUT = Path(__file__).with_name("input.jsonl")
MIDNIGHT_UTC = 1794700800.0


def main() -> None:
    # first_seen offset, last_seen offset, transport, application, count
    groups = (
        (-3, -3, "TCP", "HTTP", 1),
        (-1, 2, "TCP", "HTTP", 4),
        (0, 0, "UDP", "DNS", 1),
        (1, 1, "TCP", "DNS", 1),
        (3599, 3599, "", None, 1),
        (7200, 7200, "UDP", "UNKNOWN", 1),
        (7200.5, 7200.5, "TCP", "TLS", 1),
        (7201, 7201, "UDP", "DNS", 1),
    )
    with OUTPUT.open("w", encoding="utf-8") as output:
        for index, (first_offset, last_offset, transport, application, count) in enumerate(groups, start=1):
            first_seen = MIDNIGHT_UTC + first_offset
            record = {
                "alert_id": f"13000000-0000-4000-8000-{index:012d}",
                "sid": 4130000 + index,
                "msg": f"TC13 alert group {index}",
                "severity": "HIGH",
                "timestamp": first_seen,
                "src_ip": "192.0.2.13",
                "dst_ip": "198.51.100.53",
                "protocol": transport,
                "application_protocol": application,
                "first_seen": first_seen,
                "last_seen": MIDNIGHT_UTC + last_offset,
                "count": count,
            }
            output.write(json.dumps(record, separators=(",", ":")) + "\n")
    print(f"Wrote {len(groups)} alert groups to {OUTPUT.name}")


if __name__ == "__main__":
    main()
