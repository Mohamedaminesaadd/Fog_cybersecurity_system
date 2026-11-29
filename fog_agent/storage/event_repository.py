"""Persistence of normalised security events."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from pydantic import ValidationError

from fog_agent.models.events import SecurityEvent
from fog_agent.storage.database import (
    CorruptRecordError,
    Database,
    check_limit,
    existing_keys,
    from_db_time,
    ip_text,
    json_text,
    to_db_time,
)

_COLUMNS = (
    "event_id", "node_id", "timestamp", "source", "event_type", "source_ip", "destination_ip",
    "source_port", "destination_port", "protocol", "severity", "raw_event", "stored_at",
)
_INSERT = (
    f"INSERT INTO events ({', '.join(_COLUMNS)}) VALUES ({', '.join('?' * len(_COLUMNS))}) "
    "ON CONFLICT (event_id) DO NOTHING"
)


@dataclass(frozen=True, slots=True)
class InsertSummary:
    """Outcome of a batch insert. ``inserted`` keeps the input order."""

    inserted: list[str]
    duplicates: list[str]


class EventRepository:
    """Events observed by this node. ``event_id`` is unique: re-read events are dropped."""

    def __init__(self, database: Database) -> None:
        self._db = database

    async def add(self, event: SecurityEvent) -> bool:
        """Store one event. Returns False if it was already stored."""
        return bool((await self.add_many([event])).inserted)

    async def add_many(self, events: Iterable[SecurityEvent]) -> InsertSummary:
        """Store a batch in one transaction: either every new event is stored, or none."""
        unique: dict[str, SecurityEvent] = {}
        repeated: list[str] = []
        for event in events:
            if event.event_id in unique:
                repeated.append(event.event_id)
            else:
                unique[event.event_id] = event
        if not unique:
            return InsertSummary([], repeated)

        stored_at = self._db.now()
        rows = [self._row(event, stored_at) for event in unique.values()]  # validates before writing
        async with self._db.transaction() as connection:
            existing = await existing_keys(connection, "events", "event_id", list(unique))
            new_rows = [row for row in rows if row[0] not in existing]
            if new_rows:
                await connection.executemany(_INSERT, new_rows)
        return InsertSummary(
            inserted=[row[0] for row in new_rows],
            duplicates=[event_id for event_id in unique if event_id in existing] + repeated,
        )

    async def get(self, event_id: str) -> SecurityEvent | None:
        async with self._db.reader() as connection:
            cursor = await connection.execute("SELECT * FROM events WHERE event_id = ?", (event_id,))
            row = await cursor.fetchone()
        return _event_from_row(row) if row is not None else None

    async def count(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        source_ip: str | None = None,
        event_type: str | None = None,
        destination_ip: str | None = None,
        source: str | None = None,
        protocol: str | None = None,
    ) -> int:
        """Number of events matching every given filter (all events without filters)."""
        where, params = _where(since, until, source_ip, event_type, destination_ip=destination_ip, source=source,
                               protocol=protocol)
        async with self._db.reader() as connection:
            row = await (await connection.execute(f"SELECT COUNT(*) FROM events {where}", params)).fetchone()
        return int(row[0])

    async def query(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        source_ip: str | None = None,
        event_type: str | None = None,
        destination_ip: str | None = None,
        source: str | None = None,
        protocol: str | None = None,
        limit: int = 100,
    ) -> list[SecurityEvent]:
        """Events matching every given filter, newest first (by event time)."""
        where, params = _where(since, until, source_ip, event_type, destination_ip=destination_ip, source=source,
                               protocol=protocol)
        sql = f"SELECT * FROM events {where} ORDER BY timestamp DESC, event_id LIMIT ?"
        async with self._db.reader() as connection:
            rows = await (await connection.execute(sql, (*params, check_limit(limit)))).fetchall()
        return [_event_from_row(row) for row in rows]

    async def timeline(self, *, since: datetime) -> list[tuple[datetime, str, int]]:
        """Events per hour (event time) and per sensor since ``since``: ``(hour, source, count)``."""
        sql = (
            "SELECT substr(timestamp, 1, 13) AS hour, source, COUNT(*) FROM events "
            "WHERE timestamp >= ? GROUP BY hour, source ORDER BY hour, source"
        )
        async with self._db.reader() as connection:
            rows = await (await connection.execute(sql, (to_db_time(since),))).fetchall()
        return [(datetime.strptime(row[0], "%Y-%m-%dT%H").replace(tzinfo=UTC), row[1], int(row[2])) for row in rows]

    async def delete_older_than(self, cutoff: datetime) -> int:
        """Retention: delete events whose event time is before ``cutoff``. Returns the count."""
        async with self._db.transaction() as connection:
            cursor = await connection.execute("DELETE FROM events WHERE timestamp < ?", (to_db_time(cutoff),))
        return cursor.rowcount

    def _row(self, event: SecurityEvent, stored_at: str) -> tuple[object, ...]:
        if event.node_id != self._db.node_id:
            raise ValueError(f"event {event.event_id} belongs to node {event.node_id!r}, not {self._db.node_id!r}")
        return (
            event.event_id,
            event.node_id,
            to_db_time(event.timestamp),
            event.source.value,
            event.event_type,
            ip_text(event.source_ip),
            ip_text(event.destination_ip),
            event.source_port,
            event.destination_port,
            event.protocol,
            event.severity.value if event.severity is not None else None,
            json_text(event.raw_event),
            stored_at,
        )


def _where(
    since: datetime | None,
    until: datetime | None,
    source_ip: str | None,
    event_type: str | None,
    *,
    destination_ip: str | None = None,
    source: str | None = None,
    protocol: str | None = None,
) -> tuple[str, list[object]]:
    conditions = [
        ("timestamp >= ?", to_db_time(since) if since is not None else None),
        ("timestamp <= ?", to_db_time(until) if until is not None else None),
        ("source_ip = ?", ip_text(source_ip)),
        ("destination_ip = ?", ip_text(destination_ip)),
        ("event_type = ?", event_type),
        ("source = ?", source),
        ("protocol = ?", protocol),
    ]
    active = [(sql, value) for sql, value in conditions if value is not None]
    if not active:
        return "", []
    return "WHERE " + " AND ".join(sql for sql, _ in active), [value for _, value in active]


def _event_from_row(row: sqlite3.Row) -> SecurityEvent:
    try:
        return SecurityEvent.model_validate({
            "event_id": row["event_id"],
            "node_id": row["node_id"],
            "timestamp": from_db_time(row["timestamp"]),
            "source": row["source"],
            "event_type": row["event_type"],
            "source_ip": row["source_ip"],
            "destination_ip": row["destination_ip"],
            "source_port": row["source_port"],
            "destination_port": row["destination_port"],
            "protocol": row["protocol"],
            "severity": row["severity"],
            "raw_event": json.loads(row["raw_event"]),
        })
    except (ValidationError, ValueError) as exc:
        raise CorruptRecordError(f"stored event {row['event_id']!r} is invalid: {exc}") from exc
