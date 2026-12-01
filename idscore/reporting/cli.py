"""Run the offline alert report command."""

import argparse
import sqlite3
import sys
from collections.abc import Sequence
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from idscore.alerting.repository import AlertRepository
from idscore.config import ConfigError, load_config
from idscore.reporting.generator import generate_report
from idscore.reporting.renderer import render_json, render_text


def _parse_timestamp(value: str) -> float:
    try:
        timestamp = datetime.fromisoformat(value)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        return timestamp.astimezone(UTC).timestamp()
    except (ValueError, OverflowError, OSError) as error:
        raise argparse.ArgumentTypeError(
            f"invalid ISO 8601 date or timestamp: {value!r}"
        ) from error


def parse_report_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Read the report options and normalize time bounds to Unix seconds."""
    parser = argparse.ArgumentParser(
        prog="main.py report",
        description="Generate an IDS report from stored alerts. Times without an offset use UTC.",
    )
    parser.add_argument(
        "--from", dest="from_time", metavar="TIME", type=_parse_timestamp, required=True,
        help="Start of the reporting period (ISO 8601, inclusive).",
    )
    parser.add_argument(
        "--to", dest="to_time", metavar="TIME", type=_parse_timestamp, required=True,
        help="End of the reporting period (ISO 8601, exclusive).",
    )
    parser.add_argument(
        "--config", default="config/default.yaml",
        help="YAML file overriding the default configuration.",
    )
    parser.add_argument(
        "--format", choices=("text", "json"), default="text",
        help="Report format (default: text).",
    )
    parser.add_argument(
        "--output", type=Path, metavar="FILE",
        help="Write the report to a file. By default, write to stdout.",
    )
    args = parser.parse_args(argv)
    if args.from_time >= args.to_time:
        parser.error("--from must be earlier than --to")
    return args


def run_report(argv: Sequence[str] | None = None) -> int:
    """Read saved alerts and write the requested report to stdout or a file."""
    args = parse_report_args(argv)
    try:
        config_path = Path(args.config)
        config = load_config(config_path)
        database = Path(config["alert"]["storage"]["path"]).resolve()
        output = args.output.resolve() if args.output is not None else None
        if output is not None:
            for name, path in (
                ("alert database", database),
                ("configuration file", config_path.resolve()),
            ):
                if output == path or (output.exists() and path.exists() and output.samefile(path)):
                    raise ConfigError(f"Report output must be different from the {name}: '{path}'")

        with closing(AlertRepository(database, read_only=True)) as repository:
            report = generate_report(
                repository, from_time=args.from_time, to_time=args.to_time,
                top_n=config["report"]["top_n"],
            )
        rendered = render_json(report) if args.format == "json" else render_text(report)

        if output is None:
            print(rendered)
        else:
            output.parent.mkdir(parents=True, exist_ok=True)
            with TemporaryDirectory(dir=output.parent) as directory:
                temporary = Path(directory) / "report"
                temporary.write_text(rendered + "\n", encoding="utf-8")
                temporary.replace(output)
    except (ConfigError, OSError, RuntimeError, ValueError, sqlite3.Error) as error:
        print(f"Report error: {error}", file=sys.stderr)
        return 1
    return 0
