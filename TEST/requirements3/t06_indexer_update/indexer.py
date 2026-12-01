"""Chạy từ thư mục gốc: PYTHONPATH=. python3 TEST/requirements3/t06_indexer_update/indexer.py"""

import json

from idscore.config import load_config
from idscore.detection.loader import load_rules
from idscore.detection.repository import RuleRepository
from idscore.models.event import Event

CONFIG = "TEST/requirements3/t06_indexer/config.yaml"

CASES = (
    ("TCP", 40000, 80, [3060001, 3060003, 3060004, 3060007]),
    ("TCP", 80, 40000, [3060002, 3060003, 3060004, 3060007]),
    ("TCP", 40000, 5000, [3060002, 3060003, 3060007]),
    ("UDP", 40000, 53, [3060005, 3060006, 3060007]),
    ("UDP", 40000, 123, [3060006, 3060007]),
    (None, None, None, []),
)


def main() -> int:
    repository = RuleRepository(load_rules(load_config(CONFIG)["detection"]))
    print("stats   :", json.dumps(repository.stats()))
    print("describe:", json.dumps(repository.describe()))

    failed = 0
    for packet_id, (protocol, src_port, dst_port, expected) in enumerate(CASES, start=1):
        event = Event(
            packet_id=packet_id, timestamp=float(packet_id), source="fake", source_type="pcap",
            src_ip="10.0.0.1", dst_ip="10.0.0.2", transport_protocol=protocol,
            src_port=src_port, dst_port=dst_port,
        )
        candidates = [rule.sid for rule in repository.candidates(event)]
        ok = candidates == expected
        failed += not ok
        print(f"[{packet_id}] {protocol or 'UNKNOWN'} {src_port} -> {dst_port}")
        print(f"    candidates: {candidates}")
        print(f"    kỳ vọng   : {expected} | {'khớp' if ok else 'SAI'}")

    print(f"events: {len(CASES)}, sai kỳ vọng: {failed}")
    return int(failed > 0)


if __name__ == "__main__":
    raise SystemExit(main())
