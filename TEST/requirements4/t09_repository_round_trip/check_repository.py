"""Lưu alert, mở lại kho SQLite rồi đối chiếu toàn bộ trường với đầu vào."""

import json
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from idscore.alerting.repository import AlertRepository
from idscore.models.alert import Alert

CASE = Path(__file__).resolve().parent
OPTIONAL_FIELDS = ("src_port", "dst_port", "application_protocol", "flow_id", "classtype")


def main() -> None:
    records = [json.loads(line) for line in (CASE / "input.jsonl").read_text().splitlines()]
    complete, optional_nulls = records
    assert all(complete[field] is not None and optional_nulls[field] is None for field in OPTIONAL_FIELDS)
    assert complete["count"] == 3 and complete["last_seen"] > complete["first_seen"]

    with TemporaryDirectory(prefix="ids-tc09-") as directory:
        database = Path(directory) / "alerts.sqlite3"
        with closing(AlertRepository(database)) as writer:
            for record in records:
                writer.save(Alert(**record))
        print("Saved two alerts and closed the write connection: PASS")

        restored = []
        with closing(AlertRepository(database, read_only=True)) as reader:
            for record in records:
                alert = reader.get(record["alert_id"])
                assert alert is not None
                actual = alert.to_dict()
                assert actual == record, (record, actual)
                restored.append(actual)
                print(f"Alert {alert.alert_id}: all {len(actual)} fields match, count={alert.count}")
            assert [alert.to_dict() for alert in reader.query()] == records
        print("Read-only reopen preserved IDs, timestamps, aggregation fields and optional nulls: PASS")

        with (CASE / "alerts.jsonl").open("w", encoding="utf-8") as output:
            for record in restored:
                output.write(json.dumps(record, separators=(",", ":")) + "\n")
        print("TC09 repository round trip: PASS")


if __name__ == "__main__":
    main()
