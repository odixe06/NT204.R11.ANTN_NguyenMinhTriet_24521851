"""Chạy lệnh report và đối chiếu hai định dạng với dữ liệu mẫu."""

import json
import subprocess
import sys
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

from idscore.alerting.repository import AlertRepository
from idscore.models.alert import Alert

CASE = Path(__file__).resolve().parent
ROOT = CASE.parents[2]
SECTIONS = (
    ("Severity counts", "severity_counts"),
    ("Top rule SIDs", "top_sids"),
    ("Top classification types", "top_classtypes"),
    ("Top source IPs", "top_src_ips"),
    ("Top destination IPs", "top_dst_ips"),
    ("Transport protocol counts", "transport_protocol_counts"),
    ("Application protocol counts", "application_protocol_counts"),
    ("Alerts per hour (UTC)", "alerts_per_hour"),
)
SCENARIOS = (
    (
        "populated", "2026-11-15T07:00:00+07:00", "2026-11-15T02:00:00Z",
        {
            "from_time": 1794700800.0,
            "to_time": 1794708000.0,
            "total_alerts": 3,
            "total_count": 7,
            "severity_counts": {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 0},
            "top_sids": [[4140002, 2], [4140001, 1]],
            "top_classtypes": [["misc-activity", 2], ["policy-violation", 1]],
            "top_src_ips": [["192.0.2.14", 2], ["192.0.2.15", 1]],
            "top_dst_ips": [["198.51.100.53", 2], ["198.51.100.80", 1]],
            "transport_protocol_counts": {"TCP": 1, "UDP": 2},
            "application_protocol_counts": {"DNS": 2, "HTTP": 1},
            "alerts_per_hour": {"1794700800": 2, "1794704400": 1},
        },
    ),
    (
        "empty", "2026-11-15T03:00:00Z", "2026-11-15T04:00:00Z",
        {
            "from_time": 1794711600.0,
            "to_time": 1794715200.0,
            "total_alerts": 0,
            "total_count": 0,
            "severity_counts": {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0},
            "top_sids": [],
            "top_classtypes": [],
            "top_src_ips": [],
            "top_dst_ips": [],
            "transport_protocol_counts": {},
            "application_protocol_counts": {},
            "alerts_per_hour": {},
        },
    ),
)


def check_text(text: str, report: dict, scenario: str) -> None:
    header, *sections = text.rstrip("\n").split("\n\n")
    start = datetime.fromtimestamp(report["from_time"], UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    end = datetime.fromtimestamp(report["to_time"], UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    expected_header = [
        "IDS SECURITY REPORT",
        f"Period (UTC): [{start}, {end})",
        f"Total alerts: {report['total_alerts']}",
        f"Total detections represented: {report['total_count']}",
    ]
    if header.splitlines() != expected_header or len(sections) != len(SECTIONS):
        raise AssertionError(f"{scenario}: incorrect text header or section count")

    for (title, field), section in zip(SECTIONS, sections):
        heading, *rows = section.splitlines()
        if heading != title or not rows:
            raise AssertionError(f"{scenario}: missing {title} heading or rows")
        actual = []
        if rows != ["  No data"]:
            for row in rows:
                key, count = row.strip().rsplit(": ", 1)
                actual.append((key, int(count)))

        values = report[field]
        if field == "alerts_per_hour":
            expected = [
                (datetime.fromtimestamp(int(hour), UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), count)
                for hour, count in values.items()
            ]
        elif isinstance(values, dict):
            expected = list(values.items())
        else:
            expected = [(str(key), count) for key, count in values]

        if isinstance(values, dict):
            actual.sort()
            expected.sort()
        if actual != expected:
            raise AssertionError(f"{scenario} {title}: expected {expected}, got {actual}")


def main() -> None:
    records = (CASE / "input.jsonl").read_text(encoding="utf-8").splitlines()
    with TemporaryDirectory(prefix="ids-tc14-") as directory:
        temporary = Path(directory)
        database = temporary / "alerts.sqlite3"
        config = temporary / "report.yaml"
        config.write_text(
            yaml.safe_dump({"alert": {"storage": {"path": str(database)}}}),
            encoding="utf-8",
        )
        with closing(AlertRepository(database)) as writer:
            for record in records:
                writer.save(Alert(**json.loads(record)))

        for scenario, start, end, expected in SCENARIOS:
            command = [
                sys.executable, "main.py", "report",
                "--config", str(config), "--from", start, "--to", end,
            ]
            text = subprocess.check_output(
                [*command, "--format", "text"], cwd=ROOT, encoding="utf-8",
            )
            json_path = temporary / f"{scenario}.json"
            subprocess.run(
                [*command, "--format", "json", "--output", str(json_path)],
                cwd=ROOT, check=True,
            )
            json_text = json_path.read_text(encoding="utf-8")
            report = json.loads(json_text)
            if report != expected:
                raise AssertionError(f"{scenario} JSON: expected {expected}, got {report}")
            check_text(text, report, scenario)

            (CASE / f"{scenario}_report.txt").write_text(text, encoding="utf-8")
            (CASE / f"{scenario}_report.json").write_text(json_text, encoding="utf-8")
            print(f"{scenario}: JSON matches the fixture; text agrees on all 8 statistics sections: PASS")

    print("TC14 report outputs: PASS")


if __name__ == "__main__":
    main()
