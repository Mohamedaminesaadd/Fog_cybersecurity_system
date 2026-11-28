"""Persistence of voting rounds and votes: this node's own and those received from peers.

Everything is kept: every round this node took part in or heard of, every
accepted vote, the result computed when a round closed, and the evidence of
conflicting votes. Each rule below is applied atomically, in one transaction.

Rounds
------
One row per round. ``round_id`` is a hash of the alert and the round number,
so two nodes opening the same round at the same time open one round.

=====================================  =========  ==========================================
Incoming announcement vs stored one    Result     Effect
=====================================  =========  ==========================================
none stored                            INSERTED   stored, open
identical                              DUPLICATE  nothing (re-delivered message)
names another origin node              CONFLICT   nothing; logged
open, and the incoming one wins (*)    UPDATED    its deadline and initiator are adopted
otherwise (or the round is closed)     KEPT       nothing
=====================================  =========  ==========================================

(*) The announcement that closes earliest wins; ties go to the smaller
initiator ID, then the earlier opening time. The rule does not depend on
arrival order, so nodes that received the same announcements agree on the
round's deadline. A closed round never changes.

Votes
-----
At most one vote per node and round, checked in this order:

=====================================  =========  ==========================================
Incoming vote                          Result     Effect
=====================================  =========  ==========================================
same ``vote_id`` already stored        DUPLICATE  nothing (re-delivered message)
voter already voted in this round      CONFLICT   refused; the first such vote per node and
                                                  round is kept in ``vote_conflicts``
round closed, or cast after deadline   LATE       refused
otherwise                              INSERTED   stored, even if the round is not known yet
=====================================  =========  ==========================================

Who may vote is the voting engine's decision, not storage's.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from pydantic import ValidationError

from fog_agent.models.votes import RoundResult, Vote, VotingRound
from fog_agent.storage.database import (
    CorruptRecordError,
    Database,
    check_limit,
    from_db_time,
    json_text,
    to_db_time,
)

logger = logging.getLogger(__name__)

_ROUND_COLUMNS = (
    "round_id", "alert_id", "round_number", "protocol_version", "origin_node_id", "initiator_node_id",
    "opened_at", "closes_at", "received_from", "recorded_at",
)
_VOTE_COLUMNS = (
    "vote_id", "round_id", "alert_id", "round_number", "protocol_version", "voter_node_id", "decision",
    "timestamp", "evidence", "received_from", "received_at",
)


class RoundStoreResult(StrEnum):
    INSERTED = "inserted"
    DUPLICATE = "duplicate"
    #: The stored round adopted the incoming deadline (it closes earlier).
    UPDATED = "updated"
    #: The stored round wins the merge rule, or is already closed.
    KEPT = "kept"
    CONFLICT = "conflict"


class VoteStoreResult(StrEnum):
    INSERTED = "inserted"
    DUPLICATE = "duplicate"
    #: The voter already cast a different vote in this round.
    CONFLICT = "conflict"
    #: The round is closed, or the vote was cast after its deadline.
    LATE = "late"


@dataclass(frozen=True, slots=True)
class StoredRound:
    """A round as this node holds it."""

    round: VotingRound
    #: This node itself, or the peer that announced the round.
    received_from: str
    recorded_at: datetime
    #: Result computed when the round closed; ``None`` while it is open.
    result: RoundResult | None

    @property
    def is_open(self) -> bool:
        return self.result is None


def _merge_key(round_: VotingRound) -> tuple[datetime, str, datetime]:
    return (round_.closes_at, round_.initiator_node_id, round_.opened_at)


class VoteRepository:
    """Voting rounds, votes, round results and conflicting votes."""

    _INSERT_ROUND = (
        f"INSERT INTO vote_rounds ({', '.join(_ROUND_COLUMNS)}) VALUES ({', '.join('?' * len(_ROUND_COLUMNS))})"
    )
    _INSERT_VOTE = f"INSERT INTO votes ({', '.join(_VOTE_COLUMNS)}) VALUES ({', '.join('?' * len(_VOTE_COLUMNS))})"

    def __init__(self, database: Database) -> None:
        self._db = database

    # Rounds -------------------------------------------------------------------

    async def add_round(self, round_: VotingRound, *, received_from: str) -> RoundStoreResult:
        """Record a round announcement following the merge rule in the module docstring."""
        async with self._db.transaction() as connection:
            row = await (await connection.execute(
                "SELECT * FROM vote_rounds WHERE round_id = ?", (round_.round_id,)
            )).fetchone()
            if row is None:
                await connection.execute(self._INSERT_ROUND, (
                    round_.round_id, round_.alert_id, round_.round, round_.protocol_version,
                    round_.origin_node_id, round_.initiator_node_id, to_db_time(round_.opened_at),
                    to_db_time(round_.closes_at), received_from, self._db.now(),
                ))
                return RoundStoreResult.INSERTED
            stored = _round_from_row(row)
            if stored.round == round_:
                return RoundStoreResult.DUPLICATE
            if stored.round.origin_node_id != round_.origin_node_id:
                logger.warning(
                    "refusing round announcement that names another origin for the alert",
                    extra={"event": "storage.round_conflict", "round_id": round_.round_id,
                           "stored_origin": stored.round.origin_node_id, "claimed_origin": round_.origin_node_id,
                           "received_from": received_from},
                )
                return RoundStoreResult.CONFLICT
            if not stored.is_open or _merge_key(round_) >= _merge_key(stored.round):
                return RoundStoreResult.KEPT
            await connection.execute(
                "UPDATE vote_rounds SET initiator_node_id = ?, opened_at = ?, closes_at = ?, received_from = ? "
                "WHERE round_id = ?",
                (round_.initiator_node_id, to_db_time(round_.opened_at), to_db_time(round_.closes_at),
                 received_from, round_.round_id),
            )
        logger.info(
            "round deadline merged with a concurrent announcement",
            extra={"event": "storage.round_merged", "round_id": round_.round_id,
                   "initiator_node_id": round_.initiator_node_id, "closes_at": round_.closes_at.isoformat()},
        )
        return RoundStoreResult.UPDATED

    async def get_round(self, round_id: str) -> StoredRound | None:
        async with self._db.reader() as connection:
            row = await (await connection.execute(
                "SELECT * FROM vote_rounds WHERE round_id = ?", (round_id,)
            )).fetchone()
        return _round_from_row(row) if row is not None else None

    async def rounds_for_alert(self, alert_id: str) -> list[StoredRound]:
        """Every known round on ``alert_id``, in round order."""
        async with self._db.reader() as connection:
            rows = await (await connection.execute(
                "SELECT * FROM vote_rounds WHERE alert_id = ? ORDER BY round_number", (alert_id,)
            )).fetchall()
        return [_round_from_row(row) for row in rows]

    async def open_rounds(self, *, limit: int = 1000) -> list[StoredRound]:
        """Rounds not closed yet, earliest deadline first."""
        async with self._db.reader() as connection:
            rows = await (await connection.execute(
                "SELECT * FROM vote_rounds WHERE state = 'open' ORDER BY closes_at, round_id LIMIT ?",
                (check_limit(limit),),
            )).fetchall()
        return [_round_from_row(row) for row in rows]

    async def list_rounds(self, *, alert_id: str | None = None, limit: int = 100) -> list[StoredRound]:
        """Known rounds, most recently opened first."""
        where, params = ("WHERE alert_id = ?", (alert_id,)) if alert_id is not None else ("", ())
        async with self._db.reader() as connection:
            rows = await (await connection.execute(
                f"SELECT * FROM vote_rounds {where} ORDER BY opened_at DESC, round_id LIMIT ?",
                (*params, check_limit(limit)),
            )).fetchall()
        return [_round_from_row(row) for row in rows]

    async def close_round(
        self,
        round_id: str,
        decide: Callable[[VotingRound, list[Vote], frozenset[str]], RoundResult],
    ) -> RoundResult | None:
        """Close an open round with the result ``decide`` computes from its votes.

        Reading the votes and storing the result happen in one transaction, so
        no vote can be accepted in between and left out of the result. A round
        that is already closed keeps its stored result. ``None`` if unknown.
        """
        async with self._db.transaction() as connection:
            row = await (await connection.execute(
                "SELECT * FROM vote_rounds WHERE round_id = ?", (round_id,)
            )).fetchone()
            if row is None:
                return None
            stored = _round_from_row(row)
            if stored.result is not None:
                return stored.result
            votes = [_vote_from_row(r) for r in await (await connection.execute(
                "SELECT * FROM votes WHERE round_id = ? ORDER BY voter_node_id", (round_id,)
            )).fetchall()]
            conflicted = frozenset(r[0] for r in await (await connection.execute(
                "SELECT voter_node_id FROM vote_conflicts WHERE round_id = ?", (round_id,)
            )).fetchall())
            result = decide(stored.round, votes, conflicted)
            if result.round_id != round_id or result.closed_at is None:
                raise ValueError("close_round needs a closed result for this round")
            await connection.execute(
                "UPDATE vote_rounds SET state = ?, outcome = ?, closed_at = ?, result = ? WHERE round_id = ?",
                (result.status.value, result.outcome.value if result.outcome else None,
                 to_db_time(result.closed_at), result.model_dump_json(), round_id),
            )
        return result

    async def count_rounds(self) -> int:
        async with self._db.reader() as connection:
            row = await (await connection.execute("SELECT COUNT(*) FROM vote_rounds")).fetchone()
        return int(row[0])

    # Votes --------------------------------------------------------------------

    async def record(self, vote: Vote, *, received_from: str, received_at: datetime | None = None) -> VoteStoreResult:
        """Record ``vote`` following the rules in the module docstring."""
        received = to_db_time(received_at) if received_at is not None else self._db.now()
        async with self._db.transaction() as connection:
            if await (await connection.execute(
                "SELECT 1 FROM votes WHERE vote_id = ?", (vote.vote_id,)
            )).fetchone():
                return VoteStoreResult.DUPLICATE
            if await (await connection.execute(
                "SELECT 1 FROM votes WHERE round_id = ? AND voter_node_id = ?", (vote.round_id, vote.voter_node_id)
            )).fetchone():
                await connection.execute(
                    "INSERT OR IGNORE INTO vote_conflicts "
                    "(round_id, voter_node_id, vote_id, vote, received_from, received_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (vote.round_id, vote.voter_node_id, vote.vote_id, vote.model_dump_json(), received_from, received),
                )
                outcome = VoteStoreResult.CONFLICT
            else:
                round_row = await (await connection.execute(
                    "SELECT state, closes_at FROM vote_rounds WHERE round_id = ?", (vote.round_id,)
                )).fetchone()
                if round_row is not None and (
                    round_row["state"] != "open" or vote.timestamp > from_db_time(round_row["closes_at"])
                ):
                    outcome = VoteStoreResult.LATE
                else:
                    await connection.execute(self._INSERT_VOTE, (
                        vote.vote_id, vote.round_id, vote.alert_id, vote.round, vote.protocol_version,
                        vote.voter_node_id, vote.decision.value, to_db_time(vote.timestamp),
                        json_text(vote.evidence.model_dump(mode="json")), received_from, received,
                    ))
                    return VoteStoreResult.INSERTED
        if outcome is VoteStoreResult.CONFLICT:
            logger.warning(
                "refusing a second, different vote by the same node in the same round",
                extra={"event": "storage.vote_conflict", "round_id": vote.round_id, "alert_id": vote.alert_id,
                       "voter_node_id": vote.voter_node_id, "vote_id": vote.vote_id, "received_from": received_from},
            )
        else:
            logger.info(
                "refusing vote for a closed round or cast after its deadline",
                extra={"event": "storage.vote_late", "round_id": vote.round_id, "voter_node_id": vote.voter_node_id,
                       "timestamp": vote.timestamp.isoformat()},
            )
        return outcome

    async def get(self, vote_id: str) -> Vote | None:
        async with self._db.reader() as connection:
            row = await (await connection.execute("SELECT * FROM votes WHERE vote_id = ?", (vote_id,))).fetchone()
        return _vote_from_row(row) if row is not None else None

    async def vote_of(self, round_id: str, voter_node_id: str) -> Vote | None:
        """The vote ``voter_node_id`` cast in ``round_id``, if this node holds it."""
        async with self._db.reader() as connection:
            row = await (await connection.execute(
                "SELECT * FROM votes WHERE round_id = ? AND voter_node_id = ?", (round_id, voter_node_id)
            )).fetchone()
        return _vote_from_row(row) if row is not None else None

    async def for_round(self, round_id: str) -> list[Vote]:
        """Accepted votes of a round, ordered by voter."""
        async with self._db.reader() as connection:
            rows = await (await connection.execute(
                "SELECT * FROM votes WHERE round_id = ? ORDER BY voter_node_id", (round_id,)
            )).fetchall()
        return [_vote_from_row(row) for row in rows]

    async def for_alert(self, alert_id: str) -> list[Vote]:
        """Accepted votes on an alert, in every round, ordered by round and voter."""
        async with self._db.reader() as connection:
            rows = await (await connection.execute(
                "SELECT * FROM votes WHERE alert_id = ? ORDER BY round_number, voter_node_id", (alert_id,)
            )).fetchall()
        return [_vote_from_row(row) for row in rows]

    async def conflicted_voters(self, round_id: str) -> frozenset[str]:
        """Nodes that sent conflicting votes in ``round_id``."""
        async with self._db.reader() as connection:
            rows = await (await connection.execute(
                "SELECT voter_node_id FROM vote_conflicts WHERE round_id = ?", (round_id,)
            )).fetchall()
        return frozenset(row[0] for row in rows)

    async def conflicting_votes(self, round_id: str) -> list[Vote]:
        """The refused conflicting votes of ``round_id`` (evidence of equivocation)."""
        async with self._db.reader() as connection:
            rows = await (await connection.execute(
                "SELECT vote FROM vote_conflicts WHERE round_id = ? ORDER BY voter_node_id", (round_id,)
            )).fetchall()
        try:
            return [Vote.model_validate_json(row[0]) for row in rows]
        except ValidationError as exc:
            raise CorruptRecordError(f"stored conflicting vote in round {round_id!r} is invalid: {exc}") from exc

    async def count(self) -> int:
        async with self._db.reader() as connection:
            row = await (await connection.execute("SELECT COUNT(*) FROM votes")).fetchone()
        return int(row[0])


def _round_from_row(row: sqlite3.Row) -> StoredRound:
    try:
        round_ = VotingRound.model_validate({
            "protocol_version": row["protocol_version"],
            "alert_id": row["alert_id"],
            "round": row["round_number"],
            "origin_node_id": row["origin_node_id"],
            "initiator_node_id": row["initiator_node_id"],
            "opened_at": from_db_time(row["opened_at"]),
            "closes_at": from_db_time(row["closes_at"]),
        })
        result = RoundResult.model_validate_json(row["result"]) if row["result"] is not None else None
    except (ValidationError, ValueError) as exc:
        raise CorruptRecordError(f"stored round {row['round_id']!r} is invalid: {exc}") from exc
    return StoredRound(round_, row["received_from"], from_db_time(row["recorded_at"]), result)


def _vote_from_row(row: sqlite3.Row) -> Vote:
    try:
        # vote_id is checked against the content, so a modified row is detected.
        return Vote.model_validate({
            "vote_id": row["vote_id"],
            "protocol_version": row["protocol_version"],
            "alert_id": row["alert_id"],
            "round": row["round_number"],
            "voter_node_id": row["voter_node_id"],
            "decision": row["decision"],
            "timestamp": from_db_time(row["timestamp"]),
            "evidence": json.loads(row["evidence"]),
        })
    except (ValidationError, ValueError) as exc:
        raise CorruptRecordError(f"stored vote {row['vote_id']!r} is invalid: {exc}") from exc
