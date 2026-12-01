"""SQLite storage for alert records."""

import sqlite3
from pathlib import Path

from idscore.models.alert import Alert

_SCHEMA = """
BEGIN;

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT NOT NULL PRIMARY KEY,
    sid INTEGER NOT NULL,
    msg TEXT NOT NULL,
    severity TEXT NOT NULL,
    timestamp REAL NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    protocol TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL CHECK (last_seen >= first_seen),
    src_port INTEGER,
    dst_port INTEGER,
    application_protocol TEXT,
    flow_id TEXT,
    classtype TEXT,
    count INTEGER NOT NULL CHECK (count >= 1)
);

CREATE INDEX IF NOT EXISTS alerts_by_time
    ON alerts (first_seen, alert_id);
CREATE INDEX IF NOT EXISTS alerts_by_group
    ON alerts (sid, src_ip, dst_ip, first_seen, alert_id);

COMMIT;
"""

_INSERT_ALERT = """
INSERT INTO alerts (
    alert_id, sid, msg, severity, timestamp, src_ip, dst_ip, protocol,
    first_seen, last_seen, src_port, dst_port, application_protocol, flow_id,
    classtype, count
) VALUES (
    :alert_id, :sid, :msg, :severity, :timestamp, :src_ip, :dst_ip, :protocol,
    :first_seen, :last_seen, :src_port, :dst_port, :application_protocol, :flow_id,
    :classtype, :count
)
"""


def _alert_from_row(row: sqlite3.Row) -> Alert:
    return Alert(**dict(row))


class AlertRepository:
    """Open a SQLite alert database and initialize its schema."""

    def __init__(self, path: str | Path) -> None:
        database = Path(path)
        database.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(database)
        try:
            connection.executescript(_SCHEMA)
        except BaseException:
            connection.close()
            raise
        connection.row_factory = sqlite3.Row
        self._connection = connection

    def save(self, alert: Alert) -> None:
        """Insert and commit a new alert. Raise IntegrityError for a duplicate ID."""
        with self._connection:
            self._connection.execute(_INSERT_ALERT, alert.to_dict())

    def get(self, alert_id: str) -> Alert | None:
        """Return the alert with the given ID, or None if it does not exist."""
        row = self._connection.execute(
            "SELECT * FROM alerts WHERE alert_id = ?", (alert_id,),
        ).fetchone()
        return _alert_from_row(row) if row is not None else None

    def close(self) -> None:
        """Close the database connection."""
        self._connection.close()
