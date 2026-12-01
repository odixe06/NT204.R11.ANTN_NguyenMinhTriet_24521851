"""Chạy IDS với gom nhóm bật và kiểm tra hai IP nguồn tạo hai nhóm alert."""

import json
import shutil
import subprocess
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from gen_input import DESTINATION, INTERVAL, SOURCES, START_TIME
from idscore.alerting.repository import AlertRepository
from idscore.config import load_config

CASE = Path(__file__).resolve().parent
MAIN = CASE.parents[2] / "main.py"
SID = 4060001


def main() -> None:
    aggregation = load_config(CASE / "config.yaml")["alert"]["aggregation"]
    assert aggregation["enabled"] is True
    window = aggregation["window_seconds"]

    with TemporaryDirectory(prefix="ids-tc06-") as directory:
        work = Path(directory)
        for name in ("config.yaml", "test.rules", "input.pcap"):
            shutil.copyfile(CASE / name, work / name)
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
        assert [(event["sid"], event["src_ip"], event["dst_ip"]) for event in detections] == [
            (SID, source, DESTINATION) for source in SOURCES
        ]
        first_time, second_time = [event["timestamp"] for event in detections]
        assert (first_time, second_time) == (START_TIME, START_TIME + INTERVAL)
        assert 0 < second_time - first_time < window
        print(f"Same SID and destination, distinct sources, {INTERVAL}s apart within a {window}s window: PASS")

        with closing(AlertRepository(work / "alerts.sqlite3", read_only=True)) as repository:
            alerts = repository.query()
        assert len(alerts) == 2
        assert len({alert.alert_id for alert in alerts}) == 2
        for alert, detection in zip(alerts, detections, strict=True):
            assert (alert.sid, alert.src_ip, alert.dst_ip) == (
                detection["sid"], detection["src_ip"], detection["dst_ip"],
            )
            assert alert.timestamp == alert.first_seen == alert.last_seen == detection["timestamp"]
            assert alert.flow_id == detection["flow_id"]
            assert alert.count == 1
        print("SQLite stores two distinct alert groups with count=1: PASS")

        console_ids = Counter(
            line.split()[1] for line in result.stderr.splitlines() if line.startswith("Alert ")
        )
        assert console_ids == Counter(alert.alert_id for alert in alerts)
        print("Both stored alert IDs appear on the console: PASS")

        for name in ("events.jsonl", "flows.jsonl", "detections.jsonl", "run_log.txt"):
            shutil.copyfile(work / name, CASE / name)
        with (CASE / "alerts.jsonl").open("w", encoding="utf-8") as output:
            for alert in alerts:
                output.write(json.dumps(alert.to_dict(), separators=(",", ":")) + "\n")
        print("TC06 distinct alert groups: PASS")


if __name__ == "__main__":
    main()
