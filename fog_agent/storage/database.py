"""Local SQLite database of one fog node.

Every node keeps its own database file; there is no shared or central
database. The file records the node it belongs to and refuses to be opened
by another node's configuration, so data from different nodes is never mixed
by accident (e.g. a copied file).

Concurrency
-----------
* One **writer** connection. Writes go through :meth:`Database.transaction`,
  which holds an ``asyncio.Lock`` and runs ``BEGIN IMMEDIATE`` ... ``COMMIT``,
  so transactions from concurrent coroutines never interleave, and any error
  (or cancellation) rolls the whole transaction back.
* One read-only **reader** connection (:meth:`Database.reader`). The database
  runs in WAL mode, so reads never block writes and only see committed data.
* ``busy_timeout`` makes other processes opening the same file (for example
  ``sqlite3`` for inspection) wait instead of failing.

``aiosqlite`` runs each connection in its own thread, so the event loop is
never blocked by disk I/O.

Timestamps
----------
All timestamps are stored as UTC text in one fixed-width format,
``2026-11-28T14:05:00.000000Z``, which sorts chronologically as text and is
readable in any SQLite client.

Durability
----------
``synchronous=NORMAL`` in WAL mode: a power cut can lose the last
transactions but cannot corrupt the database. Lost events are re-read by the
collectors (at-least-once), and duplicates are dropped by their identifiers.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sqlite3
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self

import aiosqlite
from pydantic import TypeAdapter, ValidationError

from fog_agent.models.common import NodeId, utc_now

if TYPE_CHECKING:
    from fog_agent.config.settings import Settings

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 2
#: UPSERT (``ON CONFLICT ... DO``) needs SQLite 3.24.
MIN_SQLITE_VERSION = (3, 24, 0)
DEFAULT_BUSY_TIMEOUT = 5.0

_NODE_ID = TypeAdapter(NodeId)
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"

_SEVERITIES = "'info', 'low', 'medium', 'high', 'critical'"
_PORT = "INTEGER CHECK ({0} BETWEEN 0 AND 65535)"

#: Columns shared by the ``alerts`` and ``peer_alerts`` tables.
_ALERT_COLUMNS = f"""
    alert_id         TEXT PRIMARY KEY CHECK (length(alert_id) = 64),
    origin_node_id   TEXT NOT NULL,
    rule_id          TEXT NOT NULL,
    category         TEXT NOT NULL,
    severity         TEXT NOT NULL CHECK (severity IN ({_SEVERITIES})),
    assessment       TEXT NOT NULL
                     CHECK (assessment IN ('observed_suspicious_activity', 'locally_detected_threat')),
    confidence       REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    title            TEXT NOT NULL,
    description      TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    first_seen       TEXT NOT NULL,
    last_seen        TEXT NOT NULL,
    source_ip        TEXT,
    destination_ip   TEXT,
    destination_port {_PORT.format("destination_port")},
    protocol         TEXT,
    event_ids        TEXT NOT NULL,
    evidence         TEXT NOT NULL,
    content_hash     TEXT NOT NULL CHECK (length(content_hash) = 64)"""

#: Tables unchanged since schema version 1.
CORE_TABLES: tuple[str, ...] = (
    """CREATE TABLE meta (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )""",
    f"""CREATE TABLE events (
        event_id         TEXT PRIMARY KEY CHECK (length(event_id) = 64),
        node_id          TEXT NOT NULL,
        timestamp        TEXT NOT NULL,
        source           TEXT NOT NULL CHECK (source IN ('suricata', 'zeek')),
        event_type       TEXT NOT NULL,
        source_ip        TEXT,
        destination_ip   TEXT,
        source_port      {_PORT.format("source_port")},
        destination_port {_PORT.format("destination_port")},
        protocol         TEXT,
        severity         TEXT CHECK (severity IN ({_SEVERITIES})),
        raw_event        TEXT NOT NULL,
        stored_at        TEXT NOT NULL
    )""",
    "CREATE INDEX idx_events_timestamp ON events (timestamp)",
    "CREATE INDEX idx_events_source_ip ON events (source_ip, timestamp)",
    "CREATE INDEX idx_events_type ON events (event_type, timestamp)",
    # Alerts raised by this node.
    f"""CREATE TABLE alerts ({_ALERT_COLUMNS},
        stored_at        TEXT NOT NULL
    )""",
    "CREATE INDEX idx_alerts_created ON alerts (created_at)",
    "CREATE INDEX idx_alerts_source_ip ON alerts (source_ip, created_at)",
    "CREATE INDEX idx_alerts_rule ON alerts (rule_id, created_at)",
    # Alerts received from peer nodes, kept apart from our own.
    f"""CREATE TABLE peer_alerts ({_ALERT_COLUMNS},
        received_from    TEXT NOT NULL,
        received_at      TEXT NOT NULL
    )""",
    "CREATE INDEX idx_peer_alerts_received ON peer_alerts (received_at)",
    "CREATE INDEX idx_peer_alerts_origin ON peer_alerts (origin_node_id, received_at)",
    "CREATE INDEX idx_peer_alerts_source_ip ON peer_alerts (source_ip, created_at)",
)

#: Voting rounds, votes and evidence of conflicting votes (schema version 2).
#: No foreign keys between them or to alerts: a vote can arrive before the
#: announcement of its round, and both before the alert they refer to.
VOTING_TABLES: tuple[str, ...] = (
    # Every round this node knows of, its own or announced by a peer, and,
    # once closed, the result this node computed (kept as it was at closing).
    """CREATE TABLE vote_rounds (
        round_id          TEXT PRIMARY KEY CHECK (length(round_id) = 64),
        alert_id          TEXT NOT NULL CHECK (length(alert_id) = 64),
        round_number      INTEGER NOT NULL CHECK (round_number BETWEEN 1 AND 1000),
        protocol_version  INTEGER NOT NULL,
        origin_node_id    TEXT NOT NULL,
        initiator_node_id TEXT NOT NULL,
        opened_at         TEXT NOT NULL,
        closes_at         TEXT NOT NULL,
        received_from     TEXT NOT NULL,
        recorded_at       TEXT NOT NULL,
        state             TEXT NOT NULL DEFAULT 'open'
                          CHECK (state IN ('open', 'final', 'insufficient_participation')),
        outcome           TEXT CHECK (outcome IN ('confirmed', 'rejected', 'inconclusive')),
        closed_at         TEXT,
        result            TEXT,
        UNIQUE (alert_id, round_number)
    )""",
    "CREATE INDEX idx_vote_rounds_state ON vote_rounds (state, closes_at)",
    # One vote per node per round: ours and our peers'.
    """CREATE TABLE votes (
        vote_id          TEXT PRIMARY KEY CHECK (length(vote_id) = 64),
        round_id         TEXT NOT NULL CHECK (length(round_id) = 64),
        alert_id         TEXT NOT NULL CHECK (length(alert_id) = 64),
        round_number     INTEGER NOT NULL CHECK (round_number BETWEEN 1 AND 1000),
        protocol_version INTEGER NOT NULL,
        voter_node_id    TEXT NOT NULL,
        decision         TEXT NOT NULL CHECK (decision IN ('confirm', 'reject', 'abstain')),
        timestamp        TEXT NOT NULL,
        evidence         TEXT NOT NULL,
        received_from    TEXT NOT NULL,
        received_at      TEXT NOT NULL,
        UNIQUE (round_id, voter_node_id)
    )""",
    "CREATE INDEX idx_votes_alert ON votes (alert_id)",
    # A second, different vote by the same node in the same round (equivocation).
    # Refused, but kept as evidence: the first one per node and round.
    """CREATE TABLE vote_conflicts (
        round_id      TEXT NOT NULL CHECK (length(round_id) = 64),
        voter_node_id TEXT NOT NULL,
        vote_id       TEXT NOT NULL CHECK (length(vote_id) = 64),
        vote          TEXT NOT NULL,
        received_from TEXT NOT NULL,
        received_at   TEXT NOT NULL,
        PRIMARY KEY (round_id, voter_node_id)
    )""",
)

#: Complete schema of a new database (current version).
SCHEMA: tuple[str, ...] = CORE_TABLES + VOTING_TABLES

#: Statements that upgrade a database from the previous schema version.
MIGRATIONS: dict[int, tuple[str, ...]] = {
    # Version 1 stored one revisable vote per node and alert, without rounds.
    # Those rows are kept, renamed, for reference; the voting engine does not read them.
    2: (
        "DROP INDEX IF EXISTS idx_votes_voter",
        "ALTER TABLE votes RENAME TO votes_v1",
        *VOTING_TABLES,
    ),
}


class StorageError(Exception):
    """The database could not be opened, read or written."""


class DatabaseNodeMismatch(StorageError):
    """The database file belongs to another fog node."""


class CorruptRecordError(StorageError):
    """A stored row no longer passes model validation."""


def to_db_time(value: datetime) -> str:
    """Encode an aware datetime as fixed-width UTC text (sortable)."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamps must be timezone-aware")
    return value.astimezone(UTC).strftime(_TIME_FORMAT)


def from_db_time(value: str) -> datetime:
    return datetime.strptime(value, _TIME_FORMAT).replace(tzinfo=UTC)


# Helpers shared by the repositories ----------------------------------------------

#: Largest number of rows a single query may return.
MAX_QUERY_LIMIT = 10_000
_LOOKUP_CHUNK = 500


def json_text(value: Any) -> str:
    """JSON for storage. ASCII-only, so any string (even unpaired surrogates) round-trips."""
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def ip_text(value: Any) -> str | None:
    """Canonical text of an address (``2001:DB8::1`` -> ``2001:db8::1``) for storage and lookups."""
    return None if value is None else str(ip_address(str(value)))


def check_limit(limit: int) -> int:
    if not 1 <= limit <= MAX_QUERY_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_QUERY_LIMIT}")
    return limit


async def existing_keys(connection: aiosqlite.Connection, table: str, column: str, keys: list[str]) -> set[str]:
    """Which of ``keys`` are already stored (``table``/``column`` are trusted constants)."""
    found: set[str] = set()
    for start in range(0, len(keys), _LOOKUP_CHUNK):
        chunk = keys[start : start + _LOOKUP_CHUNK]
        marks = ",".join("?" * len(chunk))
        cursor = await connection.execute(f"SELECT {column} FROM {table} WHERE {column} IN ({marks})", chunk)
        found.update(row[0] for row in await cursor.fetchall())
    return found


class Database:
    """A fog node's own SQLite database. Create with :meth:`open`."""

    def __init__(
        self,
        path: Path,
        node_id: str,
        writer: aiosqlite.Connection,
        reader: aiosqlite.Connection,
        clock: Callable[[], datetime],
    ) -> None:
        self.path = path
        self.node_id = node_id
        self._writer = writer
        self._reader = reader
        self._clock = clock
        self._write_lock = asyncio.Lock()
        self._closed = False

    # Lifecycle ----------------------------------------------------------------

    @classmethod
    async def open(
        cls,
        path: str | os.PathLike[str],
        node_id: str,
        *,
        clock: Callable[[], datetime] = utc_now,
        busy_timeout: float = DEFAULT_BUSY_TIMEOUT,
    ) -> Self:
        """Open (and on first use, create) the database of ``node_id`` at ``path``."""
        if sqlite3.sqlite_version_info < MIN_SQLITE_VERSION:
            raise StorageError(
                f"SQLite {sqlite3.sqlite_version} is too old; "
                f"{'.'.join(map(str, MIN_SQLITE_VERSION))} or newer is required"
            )
        try:
            node_id = _NODE_ID.validate_python(node_id)
        except ValidationError:
            raise ValueError(f"invalid node id {node_id!r}") from None
        path = Path(path)
        if str(path) == ":memory:":
            raise ValueError("a file path is required (the reader and writer share the file)")
        _create_private_file(path)

        timeout_ms = int(busy_timeout * 1000)
        writer = reader = None
        try:
            writer = await aiosqlite.connect(path, isolation_level=None)
            writer.row_factory = sqlite3.Row
            await writer.execute(f"PRAGMA busy_timeout = {timeout_ms}")
            mode = await (await writer.execute("PRAGMA journal_mode = WAL")).fetchone()
            if mode is None or str(mode[0]).lower() != "wal":
                raise StorageError(f"could not enable WAL mode on {path}")
            await writer.execute("PRAGMA synchronous = NORMAL")
            await writer.execute("PRAGMA foreign_keys = ON")
            await _initialise(writer, node_id, path)

            reader = await aiosqlite.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, isolation_level=None)
            reader.row_factory = sqlite3.Row
            await reader.execute(f"PRAGMA busy_timeout = {timeout_ms}")
            await reader.execute("PRAGMA query_only = ON")
        except BaseException as exc:
            for connection in (reader, writer):
                if connection is not None:
                    await connection.close()
            if isinstance(exc, sqlite3.Error):
                raise StorageError(f"cannot open database {path}: {exc}") from exc
            raise

        logger.info(
            "database opened",
            extra={"event": "storage.opened", "path": str(path), "node_id": node_id, "schema_version": SCHEMA_VERSION},
        )
        return cls(path, node_id, writer, reader, clock)

    @classmethod
    async def from_settings(cls, settings: Settings) -> Self:
        return await cls.open(settings.database_path, settings.node_id)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        async with self._write_lock:
            await self._reader.close()
            await self._writer.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.close()

    # Access -------------------------------------------------------------------

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[aiosqlite.Connection]:
        """Exclusive write transaction: committed on success, rolled back on any error."""
        self._ensure_open()
        async with self._write_lock:
            connection = self._writer
            try:
                await connection.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise StorageError(f"cannot start transaction: {exc}") from exc
            try:
                yield connection
            except BaseException as exc:
                try:
                    await connection.execute("ROLLBACK")
                except sqlite3.Error:
                    logger.exception("rollback failed", extra={"event": "storage.rollback_failed"})
                if isinstance(exc, sqlite3.Error):
                    raise StorageError(f"transaction failed: {exc}") from exc
                raise
            try:
                await connection.execute("COMMIT")
            except sqlite3.Error as exc:
                await connection.execute("ROLLBACK")
                raise StorageError(f"commit failed: {exc}") from exc

    @asynccontextmanager
    async def reader(self) -> AsyncIterator[aiosqlite.Connection]:
        """Read-only connection that sees committed data only."""
        self._ensure_open()
        try:
            yield self._reader
        except sqlite3.Error as exc:
            raise StorageError(f"query failed: {exc}") from exc

    def now(self) -> str:
        """Current time in storage format, from the database clock."""
        return to_db_time(self._clock())

    async def schema_version(self) -> int:
        async with self.reader() as connection:
            row = await (await connection.execute("PRAGMA user_version")).fetchone()
        return int(row[0])

    async def ping(self) -> bool:
        """Cheap liveness check for health reporting (does not scan the file)."""
        try:
            async with self.reader() as connection:
                row = await (await connection.execute("SELECT 1")).fetchone()
        except StorageError:
            return False
        return row is not None and row[0] == 1

    async def quick_check(self) -> bool:
        """SQLite's structural integrity check (fast variant)."""
        async with self.reader() as connection:
            row = await (await connection.execute("PRAGMA quick_check")).fetchone()
        return row is not None and row[0] == "ok"

    def _ensure_open(self) -> None:
        if self._closed:
            raise StorageError("database is closed")


def _create_private_file(path: Path) -> None:
    """Create the database file readable by the agent only (it holds security data)."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return
    except OSError as exc:
        raise StorageError(f"cannot create database file {path}: {exc}") from exc
    os.close(fd)


async def _initialise(connection: aiosqlite.Connection, node_id: str, path: Path) -> None:
    """Create the schema on first use; otherwise check its version and owner."""
    await connection.execute("BEGIN IMMEDIATE")
    try:
        version = int((await (await connection.execute("PRAGMA user_version")).fetchone())[0])
        if version == 0:
            for statement in SCHEMA:
                await connection.execute(statement)
            await connection.execute("INSERT INTO meta (key, value) VALUES ('node_id', ?)", (node_id,))
            await connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            logger.info("database schema created", extra={"event": "storage.initialised", "path": str(path)})
        elif version > SCHEMA_VERSION:
            raise StorageError(
                f"database schema version {version} is newer than this agent supports ({SCHEMA_VERSION})"
            )
        else:
            row = await (await connection.execute("SELECT value FROM meta WHERE key = 'node_id'")).fetchone()
            owner = row[0] if row is not None else None
            if owner != node_id:
                raise DatabaseNodeMismatch(
                    f"database {path} belongs to node {owner!r}, not {node_id!r}; "
                    "each fog node must use its own database"
                )
            for target in range(version + 1, SCHEMA_VERSION + 1):
                for statement in MIGRATIONS[target]:
                    await connection.execute(statement)
                await connection.execute(f"PRAGMA user_version = {target}")
                logger.info(
                    "database schema upgraded",
                    extra={"event": "storage.migrated", "path": str(path), "from_version": target - 1,
                           "to_version": target},
                )
        await connection.execute("COMMIT")
    except BaseException:
        await connection.execute("ROLLBACK")
        raise
