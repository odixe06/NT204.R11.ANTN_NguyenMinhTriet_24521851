"""SQLite storage for alert records."""

import math
import sqlite3
from pathlib import Path

from idscore.alerting.severity import normalize_severity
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


def _open_read_only(database: Path) -> sqlite3.Connection:
    uri = f"{database.absolute().as_uri()}?mode=ro"
    try:
        connection = sqlite3.connect(uri, uri=True)
        try:
            connection.execute("SELECT * FROM alerts LIMIT 0").close()
        except BaseException:
            connection.close()
            raise
    except sqlite3.Error as error:
        raise sqlite3.OperationalError(
            f"Cannot open alert database '{database}' in read-only mode: {error}"
        ) from error
    return connection


class AlertRepository:
    """Open a SQLite alert database for writing or read-only queries."""

    def __init__(self, path: str | Path, *, read_only: bool = False) -> None:
        database = Path(path)
        if read_only:
            connection = _open_read_only(database)
        else:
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

    def query(
        self,
        *,
        from_time: float | None = None,
        to_time: float | None = None,
        severity: str | None = None,
        sid: int | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
    ) -> list[Alert]:
        """Filter alerts by first_seen in [from_time, to_time) and exact field matches."""
        filters: list[str] = []
        parameters: list[float | str | int] = []
        for condition, value in (
            ("first_seen >= ?", from_time),
            ("first_seen < ?", to_time),
            ("severity = ?", normalize_severity(severity) if severity is not None else None),
            ("sid = ?", sid),
            ("src_ip = ?", src_ip),
            ("dst_ip = ?", dst_ip),
        ):
            if value is not None:
                filters.append(condition)
                parameters.append(value)

        statement = "SELECT * FROM alerts"
        if filters:
            statement += " WHERE " + " AND ".join(filters)
        statement += " ORDER BY first_seen, alert_id"
        return [_alert_from_row(row) for row in self._connection.execute(statement, parameters)]

    def update_group(self, alert_id: str, seen_at: float) -> Alert | None:
        """Count a repeat event in the selected group and return the updated alert."""
        with self._connection:
            return self._update_group(alert_id, seen_at)

    def _update_group(self, alert_id: str, seen_at: float) -> Alert | None:
        self._connection.execute(
            """
            UPDATE alerts
            SET count = count + 1, last_seen = MAX(last_seen, ?)
            WHERE alert_id = ?
            """,
            (seen_at, alert_id),
        )
        return self.get(alert_id)

    def find_group(self, alert: Alert, *, window_seconds: float) -> Alert | None:
        """Return the latest group whose half-open window contains the alert timestamp."""
        if isinstance(window_seconds, bool) or not math.isfinite(window_seconds) or window_seconds <= 0:
            raise ValueError("Aggregation window must be a finite positive number of seconds")

        row = self._connection.execute(
            """
            SELECT * FROM alerts
            WHERE sid = ? AND src_ip = ? AND dst_ip = ? AND first_seen <= ?
            ORDER BY first_seen DESC, alert_id DESC
            LIMIT 1
            """,
            (alert.sid, alert.src_ip, alert.dst_ip, alert.timestamp),
        ).fetchone()
        # A group with an earlier first_seen also expires earlier for the same window.
        if row is None or alert.timestamp >= row["first_seen"] + window_seconds:
            return None
        return _alert_from_row(row)

    def save_or_aggregate(self, alert: Alert, *, window_seconds: float | None = None) -> Alert:
        """Persist an incoming alert, aggregating it when a window is configured."""
        if window_seconds is None:
            self.save(alert)
            return alert

        with self._connection:
            # Reserve the write lock before another connection can select the same group.
            self._connection.execute("BEGIN IMMEDIATE")
            group = self.find_group(alert, window_seconds=window_seconds)
            if group is None:
                self._connection.execute(_INSERT_ALERT, alert.to_dict())
                return alert

            updated = self._update_group(group.alert_id, alert.timestamp)
            if updated is None:
                raise RuntimeError(f"Alert group {group.alert_id} could not be updated")
            return updated

    def close(self) -> None:
        """Close the database connection."""
        self._connection.close()
