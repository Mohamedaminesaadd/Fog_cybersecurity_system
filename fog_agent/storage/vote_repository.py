"""Persistence of votes: this node's own and those received from peers.

One row per ``(alert_id, voter_node_id)`` holds the voter's *current* vote.
Recording a vote follows these rules (applied atomically):

==================================  =========  ================================
Incoming vote vs stored vote        Result     Effect
==================================  =========  ================================
none stored                         INSERTED   stored
higher revision                     UPDATED    replaces the stored vote
same revision, identical content    DUPLICATE  nothing (re-delivered message)
same revision, different content    CONFLICT   nothing; logged (equivocation)
lower revision                      STALE      nothing (arrived out of order)
==================================  =========  ================================

Votes may refer to alerts this node has not received (yet); they are kept.
"""

from __future__ import annotations

import logging
import sqlite3
from datetime import datetime
from enum import StrEnum

from pydantic import ValidationError

from fog_agent.models.common import stable_hash
from fog_agent.models.votes import Vote
from fog_agent.storage.database import CorruptRecordError, Database, from_db_time, to_db_time

logger = logging.getLogger(__name__)

_COLUMNS = ("alert_id", "voter_node_id", "decision", "reason", "cast_at", "revision", "content_hash", "received_at")


class VoteStoreResult(StrEnum):
    INSERTED = "inserted"
    UPDATED = "updated"
    DUPLICATE = "duplicate"
    STALE = "stale"
    CONFLICT = "conflict"


def vote_content_hash(vote: Vote) -> str:
    return stable_hash("vote-content", vote.model_dump(mode="json"))


class VoteRepository:
    _INSERT = f"INSERT INTO votes ({', '.join(_COLUMNS)}) VALUES ({', '.join('?' * len(_COLUMNS))})"
    _UPDATE = (
        "UPDATE votes SET decision = ?, reason = ?, cast_at = ?, revision = ?, content_hash = ?, received_at = ? "
        "WHERE alert_id = ? AND voter_node_id = ?"
    )

    def __init__(self, database: Database) -> None:
        self._db = database

    async def record(self, vote: Vote, *, received_at: datetime | None = None) -> VoteStoreResult:
        """Record ``vote`` following the revision rules in the module docstring."""
        content_hash = vote_content_hash(vote)
        received = to_db_time(received_at) if received_at is not None else self._db.now()
        async with self._db.transaction() as connection:
            cursor = await connection.execute(
                "SELECT revision, content_hash FROM votes WHERE alert_id = ? AND voter_node_id = ?",
                (vote.alert_id, vote.voter_node_id),
            )
            stored = await cursor.fetchone()
            if stored is None:
                await connection.execute(self._INSERT, (
                    vote.alert_id, vote.voter_node_id, vote.decision.value, vote.reason,
                    to_db_time(vote.cast_at), vote.revision, content_hash, received,
                ))
                return VoteStoreResult.INSERTED
            if vote.revision > stored["revision"]:
                await connection.execute(self._UPDATE, (
                    vote.decision.value, vote.reason, to_db_time(vote.cast_at), vote.revision,
                    content_hash, received, vote.alert_id, vote.voter_node_id,
                ))
                return VoteStoreResult.UPDATED
        if vote.revision < stored["revision"]:
            return VoteStoreResult.STALE
        if stored["content_hash"] == content_hash:
            return VoteStoreResult.DUPLICATE
        logger.warning(
            "refusing vote that contradicts a stored vote with the same revision",
            extra={
                "event": "storage.vote_conflict",
                "alert_id": vote.alert_id,
                "voter_node_id": vote.voter_node_id,
                "revision": vote.revision,
            },
        )
        return VoteStoreResult.CONFLICT

    async def get(self, alert_id: str, voter_node_id: str) -> Vote | None:
        async with self._db.reader() as connection:
            cursor = await connection.execute(
                "SELECT * FROM votes WHERE alert_id = ? AND voter_node_id = ?", (alert_id, voter_node_id)
            )
            row = await cursor.fetchone()
        return _vote_from_row(row) if row is not None else None

    async def for_alert(self, alert_id: str) -> list[Vote]:
        """Current vote of every node that voted on ``alert_id``, ordered by voter."""
        async with self._db.reader() as connection:
            cursor = await connection.execute(
                "SELECT * FROM votes WHERE alert_id = ? ORDER BY voter_node_id", (alert_id,)
            )
            rows = await cursor.fetchall()
        return [_vote_from_row(row) for row in rows]

    async def count(self) -> int:
        async with self._db.reader() as connection:
            row = await (await connection.execute("SELECT COUNT(*) FROM votes")).fetchone()
        return int(row[0])


def _vote_from_row(row: sqlite3.Row) -> Vote:
    try:
        return Vote.model_validate({
            "alert_id": row["alert_id"],
            "voter_node_id": row["voter_node_id"],
            "decision": row["decision"],
            "reason": row["reason"],
            "cast_at": from_db_time(row["cast_at"]),
            "revision": row["revision"],
        })
    except (ValidationError, ValueError) as exc:
        raise CorruptRecordError(f"stored vote on {row['alert_id']!r} is invalid: {exc}") from exc
