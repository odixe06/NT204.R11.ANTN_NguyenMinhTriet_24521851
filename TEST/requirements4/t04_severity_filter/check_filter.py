"""Chạy IDS và đối chiếu Detection Event với alert sau khi lọc severity."""

import json
import shutil
import subprocess
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from idscore.alerting.repository import AlertRepository

CASE = Path(__file__).resolve().parent
MAIN = CASE.parents[2] / "main.py"
INPUT = CASE.parent / "t01_alert_creation" / "input.pcap"
EXPECTED = {
    4040001: (3, "MEDIUM", False),
    4040002: (2, "HIGH", True),
    4040003: (1, "CRITICAL", True),
}


def main() -> None:
    with TemporaryDirectory(prefix="ids-tc04-") as directory:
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
        assert Counter((event["packet_id"], event["sid"]) for event in detections) == {
            (packet_id, sid): 1 for packet_id in (1, 2) for sid in EXPECTED
        }
        expected_alerts = {}
        for detection in detections:
            priority, severity, kept = EXPECTED[detection["sid"]]
            assert detection["priority"] == priority, detection
            if kept:
                expected_alerts[detection["sid"], detection["timestamp"]] = severity

        with closing(AlertRepository(work / "alerts.sqlite3", read_only=True)) as repository:
            alerts = repository.query()
        assert len(alerts) == len(expected_alerts) == 4
        assert {(alert.sid, alert.timestamp): alert.severity for alert in alerts} == expected_alerts
        assert all(alert.count == 1 for alert in alerts)

        console_ids = Counter(
            line.split()[1] for line in result.stderr.splitlines() if line.startswith("Alert ")
        )
        assert console_ids == Counter(alert.alert_id for alert in alerts)

        detection_counts = Counter(event["sid"] for event in detections)
        stored_counts = Counter(alert.sid for alert in alerts)
        print("SID      Priority  Severity  Detections  Stored")
        for sid, (priority, severity, kept) in EXPECTED.items():
            assert stored_counts[sid] == (2 if kept else 0)
            print(f"{sid:<8} {priority:<9} {severity:<9} {detection_counts[sid]:<11} {stored_counts[sid]}")

        for name in ("events.jsonl", "flows.jsonl", "detections.jsonl", "run_log.txt"):
            shutil.copyfile(work / name, CASE / name)
        with (CASE / "alerts.jsonl").open("w", encoding="utf-8") as output:
            for alert in alerts:
                output.write(json.dumps(alert.to_dict(), separators=(",", ":")) + "\n")
        print("TC04 severity filter: PASS")


if __name__ == "__main__":
    main()
