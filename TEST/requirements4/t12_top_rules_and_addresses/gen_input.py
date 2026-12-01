"""Tạo các nhóm alert có đồng hạng cho bốn bảng Top-N."""

import json
from pathlib import Path

OUTPUT = Path(__file__).with_name("input.jsonl")
START_TIME = 1794700800.0


def main() -> None:
    # first_seen offset, SID, classtype, source suffix, destination suffix, count
    groups = (
        (1, 4120003, "policy-violation", 3, 54, 1),
        (2, 4120002, "misc-activity", 20, 60, 1),
        (3, 4120003, "policy-violation", 20, 53, 1),
        (4, 412001, "attempted-recon", 10, 54, 1),
        (5, 4120002, "misc-activity", 3, 60, 1),
        (6, 4120004, None, 2, 52, 9),
        (7, 412001, "attempted-recon", 10, 60, 1),
        (8, 4120002, "misc-activity", 20, 53, 1),
        (20, 412001, "attempted-recon", 10, 53, 1),
    )
    with OUTPUT.open("w", encoding="utf-8") as output:
        for index, (offset, sid, classtype, source, destination, count) in enumerate(groups, start=1):
            first_seen = START_TIME + offset
            record = {
                "alert_id": f"12000000-0000-4000-8000-{index:012d}",
                "sid": sid,
                "msg": f"TC12 alert group {index}",
                "severity": "HIGH",
                "timestamp": first_seen,
                "src_ip": f"192.0.2.{source}",
                "dst_ip": f"198.51.100.{destination}",
                "protocol": "UDP",
                "first_seen": first_seen,
                "last_seen": first_seen + count - 1,
                "classtype": classtype,
                "count": count,
            }
            output.write(json.dumps(record, separators=(",", ":")) + "\n")
    print(f"Wrote {len(groups)} alert groups to {OUTPUT.name}")


if __name__ == "__main__":
    main()
