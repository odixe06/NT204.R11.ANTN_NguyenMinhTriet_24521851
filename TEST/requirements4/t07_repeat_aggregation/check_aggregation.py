"""Chạy IDS và kiểm tra detection lặp trong cửa sổ cập nhật cùng một alert."""

import json
import shutil
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from idscore.alerting.repository import AlertRepository
from idscore.config import load_config

CASE = Path(__file__).resolve().parent
MAIN = CASE.parents[2] / "main.py"
INPUT = CASE.parent / "t01_alert_creation" / "input.pcap"
EXPECTED_KEY = (4070001, "192.0.2.1", "198.51.100.53")


def main() -> None:
    aggregation = load_config(CASE / "config.yaml")["alert"]["aggregation"]
    assert aggregation["enabled"] is True
    window = aggregation["window_seconds"]

    with TemporaryDirectory(prefix="ids-tc07-") as directory:
        work = Path(directory)
        for name in ("config.yaml", "test.rules"):
            shutil.copyfile(CASE / name, work / name)
        shutil.copyfile(INPUT, work / "input.pcap")
        result = subprocess.run(
            [
                sys.executable, str(MAIN), "--pcap", "input.pcap", "--config", "config.yaml",
                "--output", "events.jsonl", "--flow-output", "flows.jsonl",
                "--detection-output", "detections.jsonl", "--log-file", "run_log.txt",
            ],
            cwd=work, capture_output=True, text=True,
        )
        print(result.stderr, end="")
        result.check_returncode()

        detections = [
            json.loads(line) for line in (work / "detections.jsonl").read_text().splitlines()
        ]
        assert [event["packet_id"] for event in detections] == [1, 2]
        for event in detections:
            assert (event["sid"], event["src_ip"], event["dst_ip"]) == EXPECTED_KEY
        first, second = detections
        first_seen, last_seen = first["timestamp"], second["timestamp"]
        assert (first_seen, last_seen) == (1794700800.0, 1794700800.5)
        assert 0 < last_seen - first_seen < window
        print(f"Both detections share one key and are 0.5s apart within a {window}s window: PASS")

        with closing(AlertRepository(work / "alerts.sqlite3", read_only=True)) as repository:
            alert, = repository.query()
        assert (alert.sid, alert.src_ip, alert.dst_ip) == EXPECTED_KEY
        assert alert.count == 2
        assert alert.timestamp == alert.first_seen == first_seen
        assert alert.last_seen == last_seen
        print(f"SQLite: one alert, count={alert.count}, first_seen={alert.first_seen}, last_seen={alert.last_seen}")

        console = [line for line in result.stderr.splitlines() if line.startswith("Alert ")]
        assert len(console) == 2
        assert [line.split()[1] for line in console] == [alert.alert_id, alert.alert_id]
        assert f"count=1 last_seen={first_seen} " in console[0]
        assert f"count=2 last_seen={last_seen} " in console[1]
        print("Console shows the same alert ID before and after the count update: PASS")

        for name in ("events.jsonl", "flows.jsonl", "detections.jsonl", "run_log.txt"):
            shutil.copyfile(work / name, CASE / name)
        (CASE / "alerts.jsonl").write_text(
            json.dumps(alert.to_dict(), separators=(",", ":")) + "\n", encoding="utf-8",
        )
        print("TC07 repeat aggregation: PASS")


if __name__ == "__main__":
    main()
