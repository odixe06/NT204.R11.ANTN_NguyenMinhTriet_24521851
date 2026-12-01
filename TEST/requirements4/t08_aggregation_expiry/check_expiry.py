"""Chạy IDS và kiểm tra event ở biên cuối hoặc ngoài cửa sổ tạo nhóm mới."""

import json
import shutil
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from gen_input import OFFSETS, START_TIME
from idscore.alerting.repository import AlertRepository
from idscore.config import load_config

CASE = Path(__file__).resolve().parent
MAIN = CASE.parents[2] / "main.py"
EXPECTED_KEY = (4080001, "192.0.2.1", "198.51.100.53")


def main() -> None:
    aggregation = load_config(CASE / "config.yaml")["alert"]["aggregation"]
    assert aggregation == {"enabled": True, "window_seconds": 5}

    with TemporaryDirectory(prefix="ids-tc08-") as directory:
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
        assert [event["packet_id"] for event in detections] == [1, 2, 3, 4]
        assert {
            (event["sid"], event["src_ip"], event["dst_ip"]) for event in detections
        } == {EXPECTED_KEY}
        flow_ids = {event["flow_id"] for event in detections}
        assert len(flow_ids) == 1 and None not in flow_ids
        first, inside, boundary, outside = [event["timestamp"] for event in detections]
        assert (first, inside, boundary, outside) == tuple(START_TIME + offset for offset in OFFSETS)
        assert inside < first + 5 == boundary
        assert outside > boundary + 5
        print("All detections share one key and exercise both the end boundary and expiry: PASS")

        with closing(AlertRepository(work / "alerts.sqlite3", read_only=True)) as repository:
            alerts = repository.query()
        assert [(alert.first_seen, alert.last_seen, alert.count) for alert in alerts] == [
            (first, inside, 2),
            (boundary, boundary, 1),
            (outside, outside, 1),
        ]
        for alert in alerts:
            assert (alert.sid, alert.src_ip, alert.dst_ip) == EXPECTED_KEY
            assert alert.timestamp == alert.first_seen and alert.flow_id in flow_ids
            print(f"Group first_seen={alert.first_seen}, last_seen={alert.last_seen}, count={alert.count}")
        assert len({alert.alert_id for alert in alerts}) == 3

        first_alert, boundary_alert, outside_alert = alerts
        console = [line for line in result.stderr.splitlines() if line.startswith("Alert ")]
        assert [line.split()[1] for line in console] == [
            first_alert.alert_id, first_alert.alert_id, boundary_alert.alert_id, outside_alert.alert_id,
        ]
        print("A new alert ID is created at the end boundary and after expiry: PASS")

        for name in ("events.jsonl", "flows.jsonl", "detections.jsonl", "run_log.txt"):
            shutil.copyfile(work / name, CASE / name)
        with (CASE / "alerts.jsonl").open("w", encoding="utf-8") as output:
            for alert in alerts:
                output.write(json.dumps(alert.to_dict(), separators=(",", ":")) + "\n")
        print("TC08 aggregation expiry: PASS")


if __name__ == "__main__":
    main()
