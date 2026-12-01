"""Dispatch the IDS capture and report commands."""

import sys
from collections.abc import Sequence


def main(argv: Sequence[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] == "report":
        from idscore.reporting.cli import run_report

        return run_report(args[1:])

    from idscore.cli import main as run_capture

    return run_capture(args)


if __name__ == "__main__":
    sys.exit(main())
