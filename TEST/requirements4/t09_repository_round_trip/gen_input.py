"""Tạo hai bản ghi Alert để kiểm tra lưu và đọc lại SQLite."""

import json
from pathlib import Path

OUTPUT = Path(__file__).with_name("input.jsonl")


def main() -> None:
    complete = {
        "alert_id": "09000000-0000-4000-8000-000000000001",
        "sid": 4090001,
        "msg": "TC09 client's grouped DNS alert",
        "severity": "HIGH",
        "timestamp": 1794700800.0,
        "src_ip": "192.0.2.1",
        "dst_ip": "198.51.100.53",
        "protocol": "UDP",
        "first_seen": 1794700800.0,
        "last_seen": 1794700801.5,
        "src_port": 53000,
        "dst_port": 53,
        "application_protocol": "DNS",
        "flow_id": "tc09-dns-flow",
        "classtype": "misc-activity",
        "count": 3,
    }
    optional_nulls = {
        **complete,
        "alert_id": "09000000-0000-4000-8000-000000000002",
        "sid": 4090002,
        "msg": "TC09 alert with optional fields absent",
        "severity": "LOW",
        "timestamp": 1794700802.0,
        "first_seen": 1794700802.0,
        "last_seen": 1794700802.0,
        "src_port": None,
        "dst_port": None,
        "application_protocol": None,
        "flow_id": None,
        "classtype": None,
        "count": 1,
    }
    with OUTPUT.open("w", encoding="utf-8") as output:
        for record in (complete, optional_nulls):
            output.write(json.dumps(record, separators=(",", ":")) + "\n")
    print(f"Wrote two alert records to {OUTPUT.name}")


if __name__ == "__main__":
    main()
