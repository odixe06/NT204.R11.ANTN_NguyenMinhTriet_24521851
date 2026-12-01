"""Đối chiếu thứ tự, số nhóm và giới hạn của bốn bảng Top-N."""

import json
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from gen_input import START_TIME
from idscore.alerting.repository import AlertRepository
from idscore.models.alert import Alert
from idscore.reporting.generator import generate_report

CASE = Path(__file__).resolve().parent
PERIOD = {"from_time": START_TIME, "to_time": START_TIME + 20}
EXPECTED_RANKINGS = {
    "top_sids": [(4120002, 3), (412001, 2), (4120003, 2), (4120004, 1)],
    "top_classtypes": [("misc-activity", 3), ("attempted-recon", 2), ("policy-violation", 2)],
    "top_src_ips": [("192.0.2.20", 3), ("192.0.2.10", 2), ("192.0.2.3", 2), ("192.0.2.2", 1)],
    "top_dst_ips": [
        ("198.51.100.60", 3), ("198.51.100.53", 2), ("198.51.100.54", 2), ("198.51.100.52", 1),
    ],
}


def main() -> None:
    records = (CASE / "input.jsonl").read_text(encoding="utf-8").splitlines()
    results = {"period": PERIOD, "reports": []}
    with TemporaryDirectory(prefix="ids-tc12-") as directory:
        database = Path(directory) / "alerts.sqlite3"
        with closing(AlertRepository(database)) as writer:
            for record in records:
                writer.save(Alert(**json.loads(record)))

        with closing(AlertRepository(database, read_only=True)) as reader:
            for limit in (2, 4):
                report = generate_report(reader, **PERIOD, top_n=limit)
                rankings = {
                    "top_sids": report.top_sids,
                    "top_classtypes": report.top_classtypes,
                    "top_src_ips": report.top_src_ips,
                    "top_dst_ips": report.top_dst_ips,
                }
                for name, actual in rankings.items():
                    expected = EXPECTED_RANKINGS[name][:limit]
                    if actual != expected:
                        raise AssertionError(f"Top {limit} {name}: expected {expected}, got {actual}")
                    print(f"Top {limit} {name}: {json.dumps(actual)}: PASS")
                results["reports"].append({"top_n": limit, **rankings})

    (CASE / "ranking_results.json").write_text(
        json.dumps(results, indent=2) + "\n", encoding="utf-8",
    )
    print("TC12 top rules and addresses: PASS")


if __name__ == "__main__":
    main()
