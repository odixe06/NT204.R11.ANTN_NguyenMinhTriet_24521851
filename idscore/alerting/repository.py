"""SQLite storage for alert records."""

import sqlite3
from pathlib import Path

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
        self._connection = connection

    def close(self) -> None:
        """Close the database connection."""
        self._connection.close()
