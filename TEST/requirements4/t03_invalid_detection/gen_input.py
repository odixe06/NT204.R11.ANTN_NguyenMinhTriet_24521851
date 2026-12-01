"""Tạo hai Detection Event cho TC03, trong đó event đầu thiếu IP nguồn."""

import json
from dataclasses import replace
from pathlib import Path

from idscore.models.detection import DetectionEvent

OUTPUT = Path(__file__).with_name("input.jsonl")


def main() -> None:
    valid = DetectionEvent(
        packet_id=2, timestamp=1794700800.5, sid=4030001, rev=1,
        msg="TC03 valid detection", priority=2, classtype="misc-activity",
        src_ip="192.0.2.1", src_port=53000, dst_ip="198.51.100.53", dst_port=53,
        protocol="UDP", application_protocol="DNS", flow_id="tc03-dns-flow",
    )
    missing_src = replace(
        valid, packet_id=1, timestamp=1794700800.0, msg="TC03 missing source IP",
    ).to_dict()
    del missing_src["src_ip"]

    with OUTPUT.open("w", encoding="utf-8") as output:
        for record in (missing_src, valid.to_dict()):
            output.write(json.dumps(record, separators=(",", ":")) + "\n")
    print(f"Wrote two Detection Events to {OUTPUT.name}")


if __name__ == "__main__":
    main()
