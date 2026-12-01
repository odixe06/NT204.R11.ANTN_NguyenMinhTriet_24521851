"""Chạy IDS trên PCAP của TC01 và đối chiếu alert với Detection Event."""

import json
import shutil
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

from gen_input import START_TIME
from idscore.alerting.repository import AlertRepository

CASE = Path(__file__).resolve().parent
MAIN = CASE.parents[2] / "main.py"
EXPECTED_FIELDS = {
    "sid": 4010001,
    "msg": "TC01 DNS query alert",
    "src_ip": "192.0.2.1",
    "src_port": 53000,
    "dst_ip": "198.51.100.53",
    "dst_port": 53,
    "protocol": "UDP",
    "application_protocol": "DNS",
    "classtype": "misc-activity",
}


def main() -> None:
    with TemporaryDirectory(prefix="ids-tc01-") as directory:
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
        flows = [json.loads(line) for line in (work / "flows.jsonl").read_text().splitlines()]
        with closing(AlertRepository(work / "alerts.sqlite3", read_only=True)) as repository:
            alerts = repository.query()

        assert len(detections) == len(alerts) == 2
        assert [event["packet_id"] for event in detections] == [1, 2]
        assert [event["timestamp"] for event in detections] == [START_TIME, START_TIME + 0.5]
        assert len(flows) == 1 and flows[0]["packet_count"] == 2
        print("Two valid Detection Events belong to the same DNS flow: PASS")

        for detection, alert in zip(detections, alerts, strict=True):
            assert {key: detection[key] for key in EXPECTED_FIELDS} == EXPECTED_FIELDS
            assert detection["priority"] == 2
            assert detection["flow_id"] == flows[0]["flow_id"]
            expected = {
                **EXPECTED_FIELDS,
                "alert_id": alert.alert_id,
                "severity": "HIGH",
                "timestamp": detection["timestamp"],
                "flow_id": flows[0]["flow_id"],
                "first_seen": detection["timestamp"],
                "last_seen": detection["timestamp"],
                "count": 1,
            }
            assert alert.to_dict() == expected
        print("Both alerts contain all expected fields and count=1: PASS")

        ids = {alert.alert_id for alert in alerts}
        assert len(ids) == 2 and all(UUID(alert_id).version == 4 for alert_id in ids)
        console_ids = {
            line.split()[1] for line in result.stderr.splitlines() if line.startswith("Alert ")
        }
        assert console_ids == ids
        print("Alert IDs are distinct UUIDs and match the console output: PASS")

        for name in ("events.jsonl", "flows.jsonl", "detections.jsonl", "run_log.txt"):
            shutil.copyfile(work / name, CASE / name)
        with (CASE / "alerts.jsonl").open("w", encoding="utf-8") as output:
            for alert in alerts:
                output.write(json.dumps(alert.to_dict(), separators=(",", ":")) + "\n")
        print("TC01 alert creation: PASS")


if __name__ == "__main__":
    main()
