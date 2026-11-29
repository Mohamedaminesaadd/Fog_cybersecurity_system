"""Persistence of alerts: this node's own (``alerts``) and those received from peers (``peer_alerts``).

The two are kept in separate tables, so nothing a peer sends can overwrite or
masquerade as one of this node's alerts.

Duplicates and conflicts
------------------------
The first stored version of an alert is kept.

* Own alerts: storing an ``alert_id`` again is a ``DUPLICATE`` (a replay after
  a restart re-raises the same alert, possibly with a newer ``created_at``).
* Peer alerts: an identical re-delivery is a ``DUPLICATE``; the same
  ``alert_id`` with *different content* is a ``CONFLICT``. It is logged and
  refused, so a peer cannot rewrite an alert after sending it. Nodes must
  therefore always resend the stored version of their alerts.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from pydantic import TypeAdapter, ValidationError

from fog_agent.models.alerts import Alert
from fog_agent.models.common import NodeId, stable_hash
from fog_agent.storage.database import (
    CorruptRecordError,
    Database,
    check_limit,
    from_db_time,
    ip_text,
    json_text,
    to_db_time,
)

logger = logging.getLogger(__name__)

_NODE_ID = TypeAdapter(NodeId)

_ALERT_COLUMNS = (
    "alert_id", "origin_node_id", "rule_id", "category", "severity", "assessment", "confidence",
    "title", "description", "created_at", "first_seen", "last_seen", "source_ip", "destination_ip",
    "destination_port", "protocol", "event_ids", "evidence", "content_hash",
)


class StoreResult(StrEnum):
    INSERTED = "inserted"
    DUPLICATE = "duplicate"
    CONFLICT = "conflict"


@dataclass(frozen=True, slots=True)
class ReceivedAlert:
    """An alert from a peer, with when and from whom it was received."""

    alert: Alert
    received_from: str
    received_at: datetime


def alert_content_hash(alert: Alert) -> str:
    """Hash of the alert's full content, to tell re-deliveries from rewrites."""
    return stable_hash("alert-content", alert.model_dump(mode="json"))


def _alert_values(alert: Alert) -> tuple[object, ...]:
    return (
        alert.alert_id,
        alert.origin_node_id,
        alert.rule_id,
        alert.category.value,
        alert.severity.value,
        alert.assessment.value,
        alert.confidence,
        alert.title,
        alert.description,
        to_db_time(alert.created_at),
        to_db_time(alert.first_seen),
        to_db_time(alert.last_seen),
        ip_text(alert.source_ip),
        ip_text(alert.destination_ip),
        alert.destination_port,
        alert.protocol,
        json_text(alert.event_ids),
        json_text(alert.evidence),
        alert_content_hash(alert),
    )


def _alert_from_row(row: sqlite3.Row) -> Alert:
    try:
        return Alert.model_validate({
            "alert_id": row["alert_id"],
            "origin_node_id": row["origin_node_id"],
            "rule_id": row["rule_id"],
            "category": row["category"],
            "severity": row["severity"],
            "assessment": row["assessment"],
            "confidence": row["confidence"],
            "title": row["title"],
            "description": row["description"],
            "created_at": from_db_time(row["created_at"]),
            "first_seen": from_db_time(row["first_seen"]),
            "last_seen": from_db_time(row["last_seen"]),
            "source_ip": row["source_ip"],
            "destination_ip": row["destination_ip"],
            "destination_port": row["destination_port"],
            "protocol": row["protocol"],
            "event_ids": json.loads(row["event_ids"]),
            "evidence": json.loads(row["evidence"]),
        })
    except (ValidationError, ValueError) as exc:
        raise CorruptRecordError(f"stored alert {row['alert_id']!r} is invalid: {exc}") from exc


def _where(conditions: list[tuple[str, object]]) -> tuple[str, list[object]]:
    """``WHERE`` clause from ``(sql, value)`` pairs, skipping pairs whose value is ``None``."""
    active = [(sql, value) for sql, value in conditions if value is not None]
    if not active:
        return "", []
    return "WHERE " + " AND ".join(sql for sql, _ in active), [value for _, value in active]


class AlertRepository:
    """Alerts raised by this node's own detector."""

    _INSERT = (
        f"INSERT INTO alerts ({', '.join(_ALERT_COLUMNS)}, stored_at) "
        f"VALUES ({', '.join('?' * (len(_ALERT_COLUMNS) + 1))}) ON CONFLICT (alert_id) DO NOTHING"
    )

    def __init__(self, database: Database) -> None:
        self._db = database

    async def add(self, alert: Alert) -> StoreResult:
        return (await self.add_many([alert]))[0]

    async def add_many(self, alerts: Iterable[Alert]) -> list[StoreResult]:
        """Store alerts in one transaction; results follow the input order."""
        batch = list(alerts)
        for alert in batch:
            if alert.origin_node_id != self._db.node_id:
                raise ValueError(
                    f"alert {alert.alert_id} was raised by {alert.origin_node_id!r}; "
                    "peer alerts belong in PeerAlertRepository"
                )
        stored_at = self._db.now()
        results: list[StoreResult] = []
        async with self._db.transaction() as connection:
            for alert in batch:
                cursor = await connection.execute(self._INSERT, (*_alert_values(alert), stored_at))
                results.append(StoreResult.INSERTED if cursor.rowcount == 1 else StoreResult.DUPLICATE)
        return results

    async def get(self, alert_id: str) -> Alert | None:
        async with self._db.reader() as connection:
            row = await (await connection.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))).fetchone()
        return _alert_from_row(row) if row is not None else None

    async def count(self) -> int:
        async with self._db.reader() as connection:
            row = await (await connection.execute("SELECT COUNT(*) FROM alerts")).fetchone()
        return int(row[0])

    async def count_by_severity(self) -> dict[str, int]:
        """Number of own alerts per severity (severities without alerts are absent)."""
        async with self._db.reader() as connection:
            rows = await (await connection.execute(
                "SELECT severity, COUNT(*) FROM alerts GROUP BY severity"
            )).fetchall()
        return {row[0]: int(row[1]) for row in rows}

    async def query(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        source_ip: str | None = None,
        rule_id: str | None = None,
        seen_since: datetime | None = None,
        seen_until: datetime | None = None,
        limit: int = 100,
    ) -> list[Alert]:
        """Own alerts matching every given filter, newest first (by detection time).

        ``since``/``until`` filter on detection time (``created_at``);
        ``seen_since``/``seen_until`` keep alerts whose evidence span
        (``first_seen``..``last_seen``, event time) overlaps that period.
        """
        where, params = _where([
            ("created_at >= ?", to_db_time(since) if since else None),
            ("created_at <= ?", to_db_time(until) if until else None),
            ("source_ip = ?", ip_text(source_ip)),
            ("rule_id = ?", rule_id),
            ("last_seen >= ?", to_db_time(seen_since) if seen_since else None),
            ("first_seen <= ?", to_db_time(seen_until) if seen_until else None),
        ])
        sql = f"SELECT * FROM alerts {where} ORDER BY created_at DESC, alert_id LIMIT ?"
        async with self._db.reader() as connection:
            rows = await (await connection.execute(sql, (*params, check_limit(limit)))).fetchall()
        return [_alert_from_row(row) for row in rows]


    async def without_vote_round(self, *, since: datetime, limit: int = 100) -> list[Alert]:
        """Own alerts raised since ``since`` that were never put to a vote, oldest first.

        Used at startup to share alerts whose publication was interrupted
        (the node stopped before it could open their voting round).
        """
        sql = (
            "SELECT * FROM alerts WHERE created_at >= ? AND NOT EXISTS "
            "(SELECT 1 FROM vote_rounds WHERE vote_rounds.alert_id = alerts.alert_id) "
            "ORDER BY created_at, alert_id LIMIT ?"
        )
        async with self._db.reader() as connection:
            rows = await (await connection.execute(sql, (to_db_time(since), check_limit(limit)))).fetchall()
        return [_alert_from_row(row) for row in rows]


class PeerAlertRepository:
    """Alerts received from other fog nodes."""

    _INSERT = (
        f"INSERT INTO peer_alerts ({', '.join(_ALERT_COLUMNS)}, received_from, received_at) "
        f"VALUES ({', '.join('?' * (len(_ALERT_COLUMNS) + 2))})"
    )

    def __init__(self, database: Database) -> None:
        self._db = database

    async def add(self, alert: Alert, *, received_from: str, received_at: datetime | None = None) -> StoreResult:
        """Store an alert received from ``received_from``. Never overwrites a stored version."""
        try:
            received_from = _NODE_ID.validate_python(received_from)
        except ValidationError:
            raise ValueError(f"invalid sender node id {received_from!r}") from None
        if alert.origin_node_id == self._db.node_id:
            raise ValueError(f"alert {alert.alert_id} claims to come from this node ({self._db.node_id})")
        if received_from == self._db.node_id:
            raise ValueError("a peer alert cannot be received from this node itself")

        values = _alert_values(alert)
        content_hash = values[-1]
        received = to_db_time(received_at) if received_at is not None else self._db.now()
        async with self._db.transaction() as connection:
            cursor = await connection.execute(
                "SELECT content_hash FROM peer_alerts WHERE alert_id = ?", (alert.alert_id,)
            )
            existing = await cursor.fetchone()
            if existing is None:
                await connection.execute(self._INSERT, (*values, received_from, received))
                return StoreResult.INSERTED
        if existing["content_hash"] == content_hash:
            return StoreResult.DUPLICATE
        logger.warning(
            "refusing peer alert that changes an already received alert",
            extra={
                "event": "storage.peer_alert_conflict",
                "alert_id": alert.alert_id,
                "origin_node_id": alert.origin_node_id,
                "received_from": received_from,
            },
        )
        return StoreResult.CONFLICT

    async def get(self, alert_id: str) -> ReceivedAlert | None:
        async with self._db.reader() as connection:
            cursor = await connection.execute("SELECT * FROM peer_alerts WHERE alert_id = ?", (alert_id,))
            row = await cursor.fetchone()
        return _received_from_row(row) if row is not None else None

    async def count(self) -> int:
        async with self._db.reader() as connection:
            row = await (await connection.execute("SELECT COUNT(*) FROM peer_alerts")).fetchone()
        return int(row[0])

    async def query(
        self,
        *,
        since: datetime | None = None,
        origin_node_id: str | None = None,
        source_ip: str | None = None,
        limit: int = 100,
    ) -> list[ReceivedAlert]:
        """Received alerts matching every given filter, most recently received first."""
        where, params = _where([
            ("received_at >= ?", to_db_time(since) if since else None),
            ("origin_node_id = ?", origin_node_id),
            ("source_ip = ?", ip_text(source_ip)),
        ])
        sql = f"SELECT * FROM peer_alerts {where} ORDER BY received_at DESC, alert_id LIMIT ?"
        async with self._db.reader() as connection:
            rows = await (await connection.execute(sql, (*params, check_limit(limit)))).fetchall()
        return [_received_from_row(row) for row in rows]


def _received_from_row(row: sqlite3.Row) -> ReceivedAlert:
    return ReceivedAlert(
        alert=_alert_from_row(row),
        received_from=row["received_from"],
        received_at=from_db_time(row["received_at"]),
    )
