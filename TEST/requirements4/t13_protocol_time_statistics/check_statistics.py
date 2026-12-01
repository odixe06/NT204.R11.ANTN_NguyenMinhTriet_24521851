"""Đối chiếu phân bố giao thức và số nhóm alert theo giờ UTC."""

import json
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from gen_input import MIDNIGHT_UTC
from idscore.alerting.repository import AlertRepository
from idscore.models.alert import Alert
from idscore.reporting.generator import generate_report

CASE = Path(__file__).resolve().parent
PERIOD = {"from_time": MIDNIGHT_UTC - 2, "to_time": MIDNIGHT_UTC + 7201}
EXPECTED = {
    "transport_protocol_counts": {"TCP": 3, "UDP": 2, "UNKNOWN": 1},
    "application_protocol_counts": {"DNS": 2, "HTTP": 1, "TLS": 1, "UNKNOWN": 2},
    "alerts_per_hour": {1794697200: 1, 1794700800: 3, 1794708000: 2},
}


def main() -> None:
    records = (CASE / "input.jsonl").read_text(encoding="utf-8").splitlines()
    with TemporaryDirectory(prefix="ids-tc13-") as directory:
        database = Path(directory) / "alerts.sqlite3"
        with closing(AlertRepository(database)) as writer:
            for record in records:
                writer.save(Alert(**json.loads(record)))

        with closing(AlertRepository(database, read_only=True)) as reader:
            report = generate_report(reader, **PERIOD)

    actual = {
        "transport_protocol_counts": report.transport_protocol_counts,
        "application_protocol_counts": report.application_protocol_counts,
        "alerts_per_hour": report.alerts_per_hour,
    }
    for name, values in actual.items():
        if values != EXPECTED[name]:
            raise AssertionError(f"{name}: expected {EXPECTED[name]}, got {values}")
        print(f"{name}: {json.dumps(values)}: PASS")

    (CASE / "statistics_results.json").write_text(
        json.dumps({"period": PERIOD, **actual}, indent=2) + "\n", encoding="utf-8",
    )
    print("TC13 protocol and time statistics: PASS")


if __name__ == "__main__":
    main()
