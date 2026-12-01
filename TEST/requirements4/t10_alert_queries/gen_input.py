"""Tạo bộ alert cho các ca truy vấn thời gian và bộ lọc của TC10."""

import json
from pathlib import Path

OUTPUT = Path(__file__).with_name("input.jsonl")
START_TIME = 1794700800.0
SID = 4100001
SOURCE = "192.0.2.1"
DESTINATION = "198.51.100.53"


def main() -> None:
    fixtures = (
        (9, "Starts before the period", {"last_seen": START_TIME + 19, "count": 2}),
        (10, "At the start boundary", {}),
        (12, "Different SID", {"sid": 4100002}),
        (13, "Different severity", {"severity": "MEDIUM"}),
        (15, "Different source IP", {"src_ip": "192.0.2.2"}),
        (15, "Matches all filters", {}),
        (16, "Different destination IP", {"dst_ip": "198.51.100.54"}),
        (20, "At the end boundary", {}),
    )
    with OUTPUT.open("w", encoding="utf-8") as output:
        for index, (offset, label, overrides) in enumerate(fixtures, start=1):
            timestamp = START_TIME + offset
            record = {
                "alert_id": f"10000000-0000-4000-8000-{index:012d}",
                "sid": SID,
                "msg": f"TC10 {label}",
                "severity": "HIGH",
                "timestamp": timestamp,
                "src_ip": SOURCE,
                "dst_ip": DESTINATION,
                "protocol": "UDP",
                "first_seen": timestamp,
                "last_seen": timestamp,
                "src_port": 53000,
                "dst_port": 53,
                "application_protocol": "DNS",
                "flow_id": f"tc10-flow-{index}",
                "classtype": "misc-activity",
                "count": 1,
                **overrides,
            }
            output.write(json.dumps(record, separators=(",", ":")) + "\n")
    print(f"Wrote {len(fixtures)} alerts to {OUTPUT.name}")


if __name__ == "__main__":
    main()
