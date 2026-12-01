"""Kiểm tra Alert Manager từ chối event thiếu IP và xử lý event hợp lệ tiếp theo."""

import json
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from idscore.alerting.manager import AlertManager
from idscore.alerting.repository import AlertRepository
from idscore.models.detection import DetectionEvent

CASE = Path(__file__).resolve().parent


def main() -> None:
    invalid_record, valid_record = [
        json.loads(line) for line in (CASE / "input.jsonl").read_text().splitlines()
    ]
    assert "src_ip" not in invalid_record and valid_record["src_ip"] == "192.0.2.1"
    invalid = DetectionEvent(**invalid_record)
    valid = DetectionEvent(**valid_record)
    assert (invalid.packet_id, valid.packet_id) == (1, 2)

    with TemporaryDirectory(prefix="ids-tc03-") as directory:
        database = Path(directory) / "alerts.sqlite3"
        with closing(AlertRepository(database)) as repository:
            manager = AlertManager(repository)
            rejected = manager.process(invalid)
            assert rejected.status == "rejected" and rejected.alert is None
            assert rejected.reason == "src_ip: expected an IP address"
            assert repository.query() == []
            print(f"Packet {invalid.packet_id}: status={rejected.status}, reason={rejected.reason}")
            print("Stored alerts after the rejected detection: 0")

            stored = manager.process(valid)
            assert stored.status == "stored" and stored.reason is None
            assert stored.alert is not None
            print(f"Packet {valid.packet_id}: status={stored.status}, alert_id={stored.alert.alert_id}")

        with closing(AlertRepository(database, read_only=True)) as repository:
            alert, = repository.query()
        assert alert == stored.alert
        assert (alert.sid, alert.msg, alert.src_ip, alert.timestamp) == (
            valid.sid, valid.msg, valid.src_ip, valid.timestamp,
        )
        assert alert.count == 1
        (CASE / "alerts.jsonl").write_text(
            json.dumps(alert.to_dict(), separators=(",", ":")) + "\n", encoding="utf-8",
        )
        print("Only the subsequent valid detection produced a persisted alert: PASS")
        print("TC03 invalid detection: PASS")


if __name__ == "__main__":
    main()
