"""Render alert reports for output."""

import json
from dataclasses import asdict

from idscore.reporting.generator import AlertReport


def render_json(report: AlertReport) -> str:
    """Serialize the report and all its statistics as JSON."""
    return json.dumps(asdict(report), ensure_ascii=False, indent=2, allow_nan=False)
