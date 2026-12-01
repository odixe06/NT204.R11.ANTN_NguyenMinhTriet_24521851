"""Kiểm tra AlertRepository.query() với thời gian và bộ lọc kết hợp."""

import json
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from gen_input import DESTINATION, SID, SOURCE, START_TIME
from idscore.alerting.repository import AlertRepository
from idscore.models.alert import Alert

CASE = Path(__file__).resolve().parent
PERIOD = {"from_time": START_TIME + 10, "to_time": START_TIME + 20}
QUERIES = (
    ("time_only", PERIOD, (2, 3, 4, 5, 6, 7)),
    ("time_and_severity", {**PERIOD, "severity": "HIGH"}, (2, 3, 5, 6, 7)),
    ("time_and_sid", {**PERIOD, "sid": SID}, (2, 4, 5, 6, 7)),
    ("time_and_source", {**PERIOD, "src_ip": SOURCE}, (2, 3, 4, 6, 7)),
    ("time_and_destination", {**PERIOD, "dst_ip": DESTINATION}, (2, 3, 4, 5, 6)),
    (
        "all_filters",
        {**PERIOD, "severity": "HIGH", "sid": SID, "src_ip": SOURCE, "dst_ip": DESTINATION},
        (2, 6),
    ),
    ("no_matches", {**PERIOD, "sid": 4100099}, ()),
)


def main() -> None:
    records = [json.loads(line) for line in (CASE / "input.jsonl").read_text().splitlines()]
    assert len(records) == 8
    assert records[0]["first_seen"] < PERIOD["from_time"] <= records[0]["last_seen"] < PERIOD["to_time"]
    assert records[1]["first_seen"] == PERIOD["from_time"]
    assert records[-1]["first_seen"] == PERIOD["to_time"]
    assert records[4]["first_seen"] == records[5]["first_seen"]

    results = []
    with TemporaryDirectory(prefix="ids-tc10-") as directory:
        database = Path(directory) / "alerts.sqlite3"
        with closing(AlertRepository(database)) as writer:
            for record in reversed(records):
                writer.save(Alert(**record))
        print("Seeded eight alerts in reverse order: PASS")

        with closing(AlertRepository(database, read_only=True)) as reader:
            for name, filters, indexes in QUERIES:
                alerts = reader.query(**filters)
                expected = [records[index - 1] for index in indexes]
                assert [alert.to_dict() for alert in alerts] == expected, name
                results.append({
                    "query": name, "filters": filters,
                    "alert_ids": [alert.alert_id for alert in alerts],
                })
                ids = ", ".join(str(index) for index in indexes) or "none"
                print(f"{name}: {len(alerts)} rows, fixture IDs {ids}: PASS")

    with (CASE / "query_results.jsonl").open("w", encoding="utf-8") as output:
        for result in results:
            output.write(json.dumps(result, separators=(",", ":")) + "\n")
    print("TC10 alert queries: PASS")


if __name__ == "__main__":
    main()
