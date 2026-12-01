"""Tạo các nhóm alert dùng chung cho báo cáo text và JSON của TC14."""

import json
from pathlib import Path

OUTPUT = Path(__file__).with_name("input.jsonl")
MIDNIGHT_UTC = 1794700800.0


def main() -> None:
    groups = (
        (0, 4140002, "HIGH", 14, 53, "UDP", "DNS", "misc-activity", 4),
        (3500, 4140001, "MEDIUM", 15, 80, "TCP", "HTTP", "policy-violation", 1),
        (3600, 4140002, "HIGH", 14, 53, "UDP", "DNS", "misc-activity", 2),
        (7200, 4140003, "LOW", 16, 22, "TCP", "SSH", "attempted-recon", 1),
    )
    with OUTPUT.open("w", encoding="utf-8") as output:
        for index, group in enumerate(groups, start=1):
            offset, sid, severity, source, destination, transport, application, classtype, count = group
            first_seen = MIDNIGHT_UTC + offset
            record = {
                "alert_id": f"14000000-0000-4000-8000-{index:012d}",
                "sid": sid,
                "msg": f"TC14 alert group {index}",
                "severity": severity,
                "timestamp": first_seen,
                "src_ip": f"192.0.2.{source}",
                "dst_ip": f"198.51.100.{destination}",
                "protocol": transport,
                "application_protocol": application,
                "first_seen": first_seen,
                "last_seen": first_seen + count - 1,
                "classtype": classtype,
                "count": count,
            }
            output.write(json.dumps(record, separators=(",", ":")) + "\n")
    print(f"Wrote {len(groups)} alert groups to {OUTPUT.name}")


if __name__ == "__main__":
    main()
