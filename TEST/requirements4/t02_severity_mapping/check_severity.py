"""Chạy IDS trên PCAP của TC01 và kiểm tra mapping severity của TC02."""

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
    4020001: (1, "MEDIUM"),
    4020002: (2, "CRITICAL"),
    4020003: (7, "LOW"),
    4020004: (3, "HIGH"),
    4020005: (None, "HIGH"),
}


def main() -> None:
    with TemporaryDirectory(prefix="ids-tc02-") as directory:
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
        with closing(AlertRepository(work / "alerts.sqlite3", read_only=True)) as repository:
            alerts = repository.query()

        assert len(detections) == len(alerts) == 10
        for packet_id in (1, 2):
            assert [event["sid"] for event in detections if event["packet_id"] == packet_id] == list(EXPECTED)

        alerts_by_key = {(alert.sid, alert.timestamp): alert for alert in alerts}
        assert len(alerts_by_key) == len(alerts)
        for detection in detections:
            sid = detection["sid"]
            priority, severity = EXPECTED[sid]
            assert detection["priority"] == priority, detection
            alert = alerts_by_key[(sid, detection["timestamp"])]
            assert alert.severity == severity and alert.count == 1, alert

        counts = Counter((alert.sid, alert.severity) for alert in alerts)
        print("SID      Priority  Severity  Alerts")
        for sid, (priority, severity) in EXPECTED.items():
            count = counts[sid, severity]
            assert count == 2
            print(f"{sid:<8} {json.dumps(priority):<9} {severity:<9} {count}")
        print("Custom priority mapping and fallback for unmapped or missing priorities: PASS")

        for name in ("events.jsonl", "flows.jsonl", "detections.jsonl", "run_log.txt"):
            shutil.copyfile(work / name, CASE / name)
        with (CASE / "alerts.jsonl").open("w", encoding="utf-8") as output:
            for alert in alerts:
                output.write(json.dumps(alert.to_dict(), separators=(",", ":")) + "\n")
        print("TC02 severity mapping: PASS")


if __name__ == "__main__":
    main()
