"""Chạy IDS và kiểm tra SID bị suppression qua detection, SQLite và console."""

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
SUPPRESSED_SID = 4050001
RETAINED_SID = 4050002


def main() -> None:
    with TemporaryDirectory(prefix="ids-tc05-") as directory:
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
            (packet_id, sid): 1 for packet_id in (1, 2) for sid in (SUPPRESSED_SID, RETAINED_SID)
        }
        assert all(event["priority"] == 2 for event in detections)
        print("Both SIDs produced two Detection Events at the same priority: PASS")

        with closing(AlertRepository(work / "alerts.sqlite3", read_only=True)) as repository:
            alerts = repository.query()
        assert Counter(alert.sid for alert in alerts) == {RETAINED_SID: 2}
        assert all(alert.severity == "HIGH" and alert.count == 1 for alert in alerts)
        expected_timestamps = sorted(
            event["timestamp"] for event in detections if event["sid"] == RETAINED_SID
        )
        assert [alert.timestamp for alert in alerts] == expected_timestamps
        print(f"SQLite: sid={SUPPRESSED_SID} stored=0, sid={RETAINED_SID} stored=2")

        console = [line for line in result.stderr.splitlines() if line.startswith("Alert ")]
        assert Counter(line.split()[1] for line in console) == Counter(alert.alert_id for alert in alerts)
        assert all(f"sid={RETAINED_SID} " in line for line in console)
        print("Console contains only the alerts stored for the retained SID: PASS")

        for name in ("events.jsonl", "flows.jsonl", "detections.jsonl", "run_log.txt"):
            shutil.copyfile(work / name, CASE / name)
        with (CASE / "alerts.jsonl").open("w", encoding="utf-8") as output:
            for alert in alerts:
                output.write(json.dumps(alert.to_dict(), separators=(",", ":")) + "\n")
        print("TC05 SID suppression: PASS")


if __name__ == "__main__":
    main()
