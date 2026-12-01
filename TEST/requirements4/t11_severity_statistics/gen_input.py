"""Tạo các nhóm alert đã lưu dùng để kiểm tra thống kê severity."""

import json
from pathlib import Path

OUTPUT = Path(__file__).with_name("input.jsonl")
START_TIME = 1794700800.0


def main() -> None:
    # first_seen offset, last_seen offset, severity, count
    groups = (
        (-5, 3, "HIGH", 7),
        (0, 4, "HIGH", 4),
        (2, 2, "HIGH", 1),
        (6, 8, "MEDIUM", 3),
        (9, 12, "LOW", 2),
        (10, 18, "CRITICAL", 9),
    )
    with OUTPUT.open("w", encoding="utf-8") as output:
        for index, (first_offset, last_offset, severity, count) in enumerate(groups, start=1):
            first_seen = START_TIME + first_offset
            record = {
                "alert_id": f"11000000-0000-4000-8000-{index:012d}",
                "sid": 4110000 + index,
                "msg": f"TC11 alert group {index}",
                "severity": severity,
                "timestamp": first_seen,
                "src_ip": "192.0.2.11",
                "dst_ip": "198.51.100.53",
                "protocol": "UDP",
                "first_seen": first_seen,
                "last_seen": START_TIME + last_offset,
                "count": count,
            }
            output.write(json.dumps(record, separators=(",", ":")) + "\n")
    print(f"Wrote {len(groups)} alert groups to {OUTPUT.name}")


if __name__ == "__main__":
    main()
