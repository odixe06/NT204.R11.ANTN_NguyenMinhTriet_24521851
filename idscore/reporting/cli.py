"""Parse options for the offline alert report."""

import argparse
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path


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
