"""Đối chiếu số alert, tổng count và phân bố severity từ báo cáo."""

import json
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from gen_input import START_TIME
from idscore.alerting.repository import AlertRepository
from idscore.models.alert import Alert
from idscore.reporting.generator import generate_report

CASE = Path(__file__).resolve().parent
PERIODS = (
    (
        "populated_period", START_TIME, START_TIME + 10,
        {
            "total_alerts": 4,
            "total_count": 10,
            "severity_counts": {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 1, "LOW": 1},
        },
    ),
    (
        "empty_period", START_TIME + 30, START_TIME + 40,
        {
            "total_alerts": 0,
            "total_count": 0,
            "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
        },
    ),
)


def main() -> None:
    records = (CASE / "input.jsonl").read_text(encoding="utf-8").splitlines()
    results = {}
    with TemporaryDirectory(prefix="ids-tc11-") as directory:
        database = Path(directory) / "alerts.sqlite3"
        with closing(AlertRepository(database)) as writer:
            for record in records:
                writer.save(Alert(**json.loads(record)))

        with closing(AlertRepository(database, read_only=True)) as reader:
            for name, from_time, to_time, expected in PERIODS:
                report = generate_report(reader, from_time=from_time, to_time=to_time)
                actual = {
                    "total_alerts": report.total_alerts,
                    "total_count": report.total_count,
                    "severity_counts": report.severity_counts,
                }
                if actual != expected:
                    raise AssertionError(f"{name}: expected {expected}, got {actual}")
                results[name] = {"from_time": from_time, "to_time": to_time, **actual}
                print(f"{name}: {json.dumps(actual)}: PASS")

    (CASE / "statistics_results.json").write_text(
        json.dumps(results, indent=2) + "\n", encoding="utf-8",
    )
    print("TC11 severity statistics: PASS")


if __name__ == "__main__":
    main()
