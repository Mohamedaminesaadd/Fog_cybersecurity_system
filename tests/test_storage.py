"""Local SQLite persistence tests (synthetic data, temporary database files)."""

from __future__ import annotations

import asyncio
import logging
import os
import random
import sqlite3
import stat
from datetime import UTC, datetime, timedelta, timezone

import pytest

from fog_agent.collectors import SuricataCollector, ZeekCollector
from fog_agent.detection import LocalDetector
from fog_agent.models import SecurityEvent, compute_alert_id
from fog_agent.normalization import EventNormalizer
from fog_agent.storage import (
    SCHEMA_VERSION,
    AlertRepository,
    CorruptRecordError,
    Database,
    DatabaseNodeMismatch,
    EventRepository,
    PeerAlertRepository,
    RoundStoreResult,
    StorageError,
    StoreResult,
    VoteRepository,
    VoteStoreResult,
    from_db_time,
    to_db_time,
)
from fog_agent.storage.database import CORE_TABLES
from fog_agent.voting import VotingConfig, tally_round
from tests.factories import SYNTHETIC_SURICATA_ALERT, T0, make_alert, make_event, make_round, make_vote

NODE = "FOG-01"
PEER = "FOG-02"
NOW = datetime(2026, 11, 28, 15, 0, tzinfo=UTC)


def event(i: int, **changes) -> SecurityEvent:
    """Distinct synthetic event number ``i`` (one second apart)."""
    fields = {"raw_event": {**SYNTHETIC_SURICATA_ALERT, "flow_id": i}, "timestamp": T0 + timedelta(seconds=i)}
    return make_event(**(fields | changes))


def own_alert(i: int, **changes):
    return make_alert(alert_id=compute_alert_id(NODE, "repeated_connections", str(i)), **changes)


def peer_alert(i: int, origin: str = PEER, **changes):
    return make_alert(alert_id=compute_alert_id(origin, "repeated_connections", str(i)), origin_node_id=origin, **changes)


@pytest.fixture
async def db(tmp_path):
    database = await Database.open(tmp_path / "state" / "fog.db", NODE, clock=lambda: NOW)
    yield database
    await database.close()


@pytest.fixture
def events(db):
    return EventRepository(db)


@pytest.fixture
def alerts(db):
    return AlertRepository(db)


@pytest.fixture
def peer_alerts(db):
    return PeerAlertRepository(db)


@pytest.fixture
def votes(db):
    return VoteRepository(db)


async def scalar(db: Database, sql: str, *params):
    async with db.reader() as connection:
        row = await (await connection.execute(sql, params)).fetchone()
    return None if row is None else row[0]


# --- Initialisation -----------------------------------------------------------------


async def test_initialisation_creates_schema_indexes_and_owner(db):
    async with db.reader() as connection:
        rows = await (await connection.execute("SELECT type, name FROM sqlite_master")).fetchall()
    tables = {name for kind, name in rows if kind == "table"}
    indexes = {name for kind, name in rows if kind == "index" and not name.startswith("sqlite_")}

    assert tables == {"meta", "events", "alerts", "peer_alerts", "vote_rounds", "votes", "vote_conflicts"}
    assert {"idx_events_timestamp", "idx_events_source_ip", "idx_alerts_created", "idx_peer_alerts_origin",
            "idx_vote_rounds_state", "idx_votes_alert"} <= indexes
    assert await db.schema_version() == SCHEMA_VERSION == 2
    assert await scalar(db, "SELECT value FROM meta WHERE key = 'node_id'") == NODE
    assert await scalar(db, "PRAGMA journal_mode") == "wal"
    assert await db.quick_check()


async def test_database_file_and_directory_are_created_private(tmp_path):
    path = tmp_path / "new" / "dir" / "fog.db"

    async with await Database.open(path, NODE):
        pass

    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600  # holds security data


async def test_reopening_keeps_data(tmp_path):
    path = tmp_path / "fog.db"
    async with await Database.open(path, NODE) as first:
        await EventRepository(first).add(event(1))

    async with await Database.open(path, NODE) as second:
        assert await EventRepository(second).count() == 1
        assert await second.schema_version() == SCHEMA_VERSION


async def test_another_nodes_database_is_refused(tmp_path):
    path = tmp_path / "fog.db"
    async with await Database.open(path, NODE):
        pass

    with pytest.raises(DatabaseNodeMismatch, match="belongs to node 'FOG-01', not 'FOG-02'"):
        await Database.open(path, PEER)


async def test_newer_schema_is_refused(tmp_path):
    path = tmp_path / "fog.db"
    async with await Database.open(path, NODE):
        pass
    with sqlite3.connect(path) as raw:
        raw.execute("PRAGMA user_version = 99")

    with pytest.raises(StorageError, match="newer than this agent supports"):
        await Database.open(path, NODE)


async def test_file_that_is_not_a_database_is_reported(tmp_path):
    path = tmp_path / "fog.db"
    path.write_bytes(b"this is not an sqlite database, " * 64)

    with pytest.raises(StorageError, match="cannot open database"):
        await Database.open(path, NODE)


@pytest.mark.parametrize(("path", "node_id", "message"), [(":memory:", NODE, "file path"), ("x.db", "FOG 01", "node id")])
async def test_invalid_open_arguments(tmp_path, path, node_id, message):
    with pytest.raises(ValueError, match=message):
        await Database.open(path if path == ":memory:" else tmp_path / path, node_id)


async def test_closed_database_refuses_operations(tmp_path):
    database = await Database.open(tmp_path / "fog.db", NODE)
    await database.close()

    with pytest.raises(StorageError, match="closed"):
        await EventRepository(database).count()


async def test_open_from_settings(settings_from_env, tmp_path):
    settings = settings_from_env(DATABASE_PATH=str(tmp_path / "node.db"))

    async with await Database.from_settings(settings) as database:
        assert (database.node_id, database.path) == ("FOG-01", tmp_path / "node.db")


def test_timestamps_are_stored_as_sortable_utc_text():
    plus_one = timezone(timedelta(hours=1))

    assert to_db_time(datetime(2026, 11, 28, 15, 5, tzinfo=plus_one)) == "2026-11-28T14:05:00.000000Z"
    assert from_db_time("2026-11-28T14:05:00.000000Z") == datetime(2026, 11, 28, 14, 5, tzinfo=UTC)
    moments = [datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=s) for s in (5, 0.5, 86_400 * 40, 3)]
    assert sorted(to_db_time(m) for m in moments) == [to_db_time(m) for m in sorted(moments)]
    with pytest.raises(ValueError, match="timezone-aware"):
        to_db_time(datetime(2026, 11, 28))


# --- Events -------------------------------------------------------------------------


async def test_event_round_trip_preserves_every_field(events):
    original = event(
        1,
        source_ip="2001:db8::10",
        severity=None,
        raw_event={"flow_id": 18_446_744_073_709_551_615, "nested": {"list": [1, 2.5, None, True]}, "text": "é ✓ \u0000"},
    )

    assert await events.add(original) is True
    assert await events.get(original.event_id) == original
    assert await events.get("0" * 64) is None


async def test_duplicate_event_is_not_stored_twice(events):
    assert await events.add(event(1)) is True
    assert await events.add(event(1)) is False
    assert await events.count() == 1


async def test_batch_insert_reports_new_and_duplicate_events(events):
    await events.add(event(1))

    summary = await events.add_many([event(2), event(1), event(3), event(2)])

    assert summary.inserted == [event(2).event_id, event(3).event_id]
    assert sorted(summary.duplicates) == sorted([event(1).event_id, event(2).event_id])
    assert await events.count() == 3


async def test_events_of_another_node_are_refused(events):
    with pytest.raises(ValueError, match="belongs to node 'FOG-02'"):
        await events.add_many([event(1), event(2, node_id=PEER)])
    assert await events.count() == 0


async def test_batch_insert_is_atomic_when_the_database_rejects_a_row(events):
    bad = SecurityEvent.model_construct(**{**event(99).model_dump(), "event_id": "f" * 64, "source_port": 70_000})

    with pytest.raises(StorageError, match="CHECK constraint failed"):
        await events.add_many([event(1), event(2), bad])  # bypasses model validation on purpose

    assert await events.count() == 0  # the two valid events were rolled back too


async def test_query_filters_and_ordering(events):
    await events.add_many([
        event(1, source_ip="203.0.113.10", event_type="suricata.alert"),
        event(2, source_ip="2001:db8::1", event_type="suricata.dns"),
        event(3, source_ip="203.0.113.10", event_type="suricata.flow"),
        event(4, source_ip="198.51.100.7", event_type="suricata.alert"),
    ])

    newest_first = [e.raw_event["flow_id"] for e in await events.query()]
    by_ip = [e.raw_event["flow_id"] for e in await events.query(source_ip="203.0.113.10")]
    by_ipv6 = [e.raw_event["flow_id"] for e in await events.query(source_ip="2001:DB8:0::1")]  # other spelling
    window = await events.query(since=T0 + timedelta(seconds=2), until=T0 + timedelta(seconds=3))
    alerts_only = await events.query(event_type="suricata.alert", limit=1)

    assert newest_first == [4, 3, 2, 1]
    assert by_ip == [3, 1] and by_ipv6 == [2]
    assert [e.raw_event["flow_id"] for e in window] == [3, 2]
    assert [e.raw_event["flow_id"] for e in alerts_only] == [4]


@pytest.mark.parametrize("limit", [0, 10_001])
async def test_query_limit_is_bounded(events, limit):
    with pytest.raises(ValueError, match="limit"):
        await events.query(limit=limit)


@pytest.mark.parametrize(
    ("sql", "index"),
    [
        ("SELECT * FROM events WHERE source_ip = ? AND timestamp >= ? ORDER BY timestamp DESC LIMIT 10", "idx_events_source_ip"),
        ("SELECT * FROM events WHERE event_type = ? ORDER BY timestamp DESC LIMIT 10", "idx_events_type"),
        ("SELECT * FROM alerts WHERE created_at >= ? ORDER BY created_at DESC LIMIT 10", "idx_alerts_created"),
        ("SELECT * FROM peer_alerts WHERE origin_node_id = ? ORDER BY received_at DESC LIMIT 10", "idx_peer_alerts_origin"),
    ],
)
async def test_common_queries_use_an_index(db, sql, index):
    async with db.reader() as connection:
        plan = await (await connection.execute(f"EXPLAIN QUERY PLAN {sql}", ("x",) * sql.count("?"))).fetchall()

    assert any(index in row[3] for row in plan), plan


async def test_retention_deletes_old_events_only(events):
    await events.add_many([event(i) for i in range(10)])

    deleted = await events.delete_older_than(T0 + timedelta(seconds=4))

    assert deleted == 4 and await events.count() == 6


async def test_event_times_are_stored_in_utc(db, events):
    await events.add(event(0))

    assert await scalar(db, "SELECT timestamp FROM events") == "2026-11-28T14:05:00.000000Z"
    assert await scalar(db, "SELECT stored_at FROM events") == "2026-11-28T15:00:00.000000Z"


async def test_tampered_row_is_detected_on_read(db, events):
    await events.add(event(1))
    async with db.transaction() as connection:
        await connection.execute("UPDATE events SET source_ip = 'not-an-ip'")

    with pytest.raises(CorruptRecordError, match="is invalid"):
        await events.get(event(1).event_id)


# --- Own alerts ---------------------------------------------------------------------


async def test_alert_round_trip(alerts):
    original = own_alert(1, assessment="locally_detected_threat", confidence=0.85,
                         evidence={"correlated_with": {"rule:unusual_traffic": []}, "attempts": 25})

    assert await alerts.add(original) is StoreResult.INSERTED
    assert await alerts.get(original.alert_id) == original


async def test_re_raised_alert_is_a_duplicate_and_the_first_version_is_kept(alerts):
    first = own_alert(1)
    replay = own_alert(1, created_at=NOW)  # same finding re-detected after a restart

    assert await alerts.add_many([first, replay]) == [StoreResult.INSERTED, StoreResult.DUPLICATE]
    assert (await alerts.get(first.alert_id)).created_at == first.created_at


async def test_peer_alert_cannot_be_stored_as_own(alerts):
    with pytest.raises(ValueError, match="PeerAlertRepository"):
        await alerts.add(peer_alert(1))


async def test_alert_query_filters(alerts):
    await alerts.add_many([
        own_alert(1, created_at=T0, source_ip="203.0.113.10"),
        own_alert(2, created_at=T0 + timedelta(minutes=1), rule_id="suspicious_dns", source_ip="10.8.0.3"),
        own_alert(3, created_at=T0 + timedelta(minutes=2), source_ip="203.0.113.10"),
    ])

    def ids(result):
        return [a.alert_id for a in result]

    assert ids(await alerts.query()) == [own_alert(i).alert_id for i in (3, 2, 1)]
    assert ids(await alerts.query(source_ip="203.0.113.10")) == [own_alert(i).alert_id for i in (3, 1)]
    assert ids(await alerts.query(rule_id="suspicious_dns")) == [own_alert(2).alert_id]
    assert ids(await alerts.query(since=T0 + timedelta(minutes=1))) == [own_alert(i).alert_id for i in (3, 2)]


async def test_database_refuses_a_self_confirmed_alert_even_without_the_model(db):
    values = ["a" * 64, NODE, "r", "other", "high", "collaboratively_confirmed_threat", 0.9, "t", "d",
              "x", "x", "x", None, None, None, None, "[]", "{}", "b" * 64, "x"]
    with pytest.raises(StorageError, match="CHECK constraint failed"):
        async with db.transaction() as connection:
            await connection.execute(f"INSERT INTO alerts VALUES ({','.join('?' * len(values))})", values)


# --- Peer alerts --------------------------------------------------------------------


async def test_peer_alert_round_trip_with_receipt(peer_alerts):
    original = peer_alert(1)

    assert await peer_alerts.add(original, received_from=PEER) is StoreResult.INSERTED
    received = await peer_alerts.get(original.alert_id)
    assert (received.alert, received.received_from, received.received_at) == (original, PEER, NOW)


async def test_redelivered_peer_alert_is_a_duplicate(peer_alerts):
    await peer_alerts.add(peer_alert(1), received_from=PEER)

    assert await peer_alerts.add(peer_alert(1), received_from=PEER) is StoreResult.DUPLICATE
    assert await peer_alerts.count() == 1


async def test_peer_cannot_rewrite_an_alert_it_already_sent(peer_alerts, caplog):
    await peer_alerts.add(peer_alert(1, severity="low"), received_from=PEER)

    result = await peer_alerts.add(peer_alert(1, severity="critical"), received_from=PEER)

    assert result is StoreResult.CONFLICT
    assert (await peer_alerts.get(peer_alert(1).alert_id)).alert.severity.value == "low"
    assert any(r.__dict__.get("event") == "storage.peer_alert_conflict" for r in caplog.records)


@pytest.mark.parametrize(
    ("alert_origin", "sender", "message"),
    [(NODE, PEER, "claims to come from this node"), (PEER, NODE, "this node itself"), (PEER, "FOG 02", "invalid sender")],
)
async def test_invalid_peer_alert_origins_are_refused(peer_alerts, alert_origin, sender, message):
    with pytest.raises(ValueError, match=message):
        await peer_alerts.add(peer_alert(1, origin=alert_origin), received_from=sender)


async def test_own_and_peer_alerts_are_kept_apart(alerts, peer_alerts):
    mine = own_alert(1)
    impostor = make_alert(alert_id=mine.alert_id, origin_node_id=PEER, title="Different content")
    await alerts.add(mine)

    assert await peer_alerts.add(impostor, received_from=PEER) is StoreResult.INSERTED
    assert await alerts.get(mine.alert_id) == mine  # untouched


async def test_peer_alert_query(peer_alerts):
    await peer_alerts.add(peer_alert(1), received_from=PEER, received_at=T0)
    await peer_alerts.add(peer_alert(2, origin="FOG-03"), received_from="FOG-03", received_at=T0 + timedelta(minutes=1))
    await peer_alerts.add(peer_alert(3), received_from=PEER, received_at=T0 + timedelta(minutes=2))

    from_fog2 = await peer_alerts.query(origin_node_id=PEER)
    recent = await peer_alerts.query(since=T0 + timedelta(minutes=1))

    assert [r.alert.alert_id for r in from_fog2] == [peer_alert(3).alert_id, peer_alert(1).alert_id]
    assert [r.received_from for r in recent] == [PEER, "FOG-03"]


# --- Voting rounds and votes -----------------------------------------------------------


def closing_decision(round_, votes, conflicted):
    """Close a round with the voting engine's own rule (as FOG-01, which raised the alert)."""
    return tally_round(round_, votes, eligible=("FOG-02", "FOG-03"), config=VotingConfig(), computed_by=NODE,
                       now=round_.closes_at, conflicted=conflicted, closing=True)


async def test_vote_round_trip(votes):
    vote = make_vote()

    assert await votes.record(vote, received_from=PEER) is VoteStoreResult.INSERTED
    assert await votes.get(vote.vote_id) == vote
    assert await votes.vote_of(vote.round_id, PEER) == vote
    assert await scalar(votes._db, "SELECT received_from FROM votes") == PEER


async def test_redelivered_vote_is_a_duplicate(votes):
    vote = make_vote()
    await votes.record(vote, received_from=PEER)

    assert await votes.record(vote, received_from=PEER) is VoteStoreResult.DUPLICATE
    assert await votes.count() == 1


async def test_a_second_vote_in_the_same_round_is_refused_and_kept_as_evidence(votes, caplog):
    first = make_vote(decision="confirm")
    await votes.record(first, received_from=PEER)

    second = make_vote(decision="reject")
    third = make_vote(decision="abstain")
    assert await votes.record(second, received_from=PEER) is VoteStoreResult.CONFLICT
    assert await votes.record(third, received_from=PEER) is VoteStoreResult.CONFLICT

    assert await votes.vote_of(first.round_id, PEER) == first  # the first vote stands
    assert await votes.conflicted_voters(first.round_id) == {PEER}
    assert await votes.conflicting_votes(first.round_id) == [second]  # bounded: one per node and round
    assert any(r.__dict__.get("event") == "storage.vote_conflict" for r in caplog.records)


async def test_a_node_votes_once_per_round_but_again_in_a_later_round(votes):
    assert await votes.record(make_vote(round=1), received_from=PEER) is VoteStoreResult.INSERTED
    assert await votes.record(make_vote(round=2, decision="abstain"), received_from=PEER) is VoteStoreResult.INSERTED
    assert [v.round for v in await votes.for_alert(make_vote().alert_id)] == [1, 2]


async def test_vote_may_arrive_before_its_round_and_its_alert(votes, alerts, peer_alerts):
    vote = make_vote(alert_id="d" * 64)

    assert await votes.record(vote, received_from=PEER) is VoteStoreResult.INSERTED
    assert await votes.get_round(vote.round_id) is None
    assert await alerts.get(vote.alert_id) is None and await peer_alerts.get(vote.alert_id) is None


async def test_late_votes_are_refused(votes):
    round_ = make_round()  # open from T0 to T0 + 5 min
    await votes.add_round(round_, received_from=NODE)

    after_deadline = make_vote(timestamp=round_.closes_at + timedelta(microseconds=1))
    at_deadline = make_vote(voter_node_id="FOG-03", timestamp=round_.closes_at)
    assert await votes.record(after_deadline, received_from=PEER) is VoteStoreResult.LATE
    assert await votes.record(at_deadline, received_from="FOG-03") is VoteStoreResult.INSERTED

    await votes.close_round(round_.round_id, closing_decision)
    assert await votes.record(make_vote(), received_from=PEER) is VoteStoreResult.LATE  # round closed
    assert [v.voter_node_id for v in await votes.for_round(round_.round_id)] == ["FOG-03"]


async def test_round_round_trip_and_duplicate(votes):
    round_ = make_round()

    assert await votes.add_round(round_, received_from=NODE) is RoundStoreResult.INSERTED
    assert await votes.add_round(round_, received_from=NODE) is RoundStoreResult.DUPLICATE
    stored = await votes.get_round(round_.round_id)
    assert (stored.round, stored.received_from, stored.is_open, stored.result) == (round_, NODE, True, None)
    assert await votes.count_rounds() == 1


@pytest.mark.parametrize("order", [(0, 1, 2), (2, 1, 0), (1, 2, 0), (1, 0, 2)])
async def test_concurrent_announcements_of_a_round_merge_the_same_way_in_any_order(tmp_path, order):
    announcements = [
        make_round(initiator_node_id="FOG-01", closes_at=T0 + timedelta(minutes=5)),
        make_round(initiator_node_id="FOG-03", closes_at=T0 + timedelta(minutes=4)),
        make_round(initiator_node_id="FOG-02", closes_at=T0 + timedelta(minutes=4)),
    ]
    async with await Database.open(tmp_path / "fog.db", NODE) as database:
        repository = VoteRepository(database)
        for index in order:
            await repository.add_round(announcements[index], received_from=announcements[index].initiator_node_id)
        stored = await repository.get_round(announcements[0].round_id)

    # Earliest deadline wins, then the smaller initiator ID: whatever the arrival order.
    assert stored.round == announcements[2]


async def test_merge_results_are_reported(votes):
    later, earlier = make_round(closes_at=T0 + timedelta(minutes=5)), make_round(closes_at=T0 + timedelta(minutes=3))
    await votes.add_round(later, received_from=NODE)

    assert await votes.add_round(earlier, received_from=NODE) is RoundStoreResult.UPDATED
    assert await votes.add_round(later, received_from=NODE) is RoundStoreResult.KEPT


async def test_announcement_naming_another_origin_is_a_conflict(votes, caplog):
    await votes.add_round(make_round(), received_from=NODE)

    assert await votes.add_round(make_round(origin_node_id="FOG-03"), received_from="FOG-03") is (
        RoundStoreResult.CONFLICT
    )
    assert (await votes.get_round(make_round().round_id)).round.origin_node_id == "FOG-01"
    assert any(r.__dict__.get("event") == "storage.round_conflict" for r in caplog.records)


async def test_closing_stores_the_result_once_and_a_closed_round_never_changes(tmp_path):
    path = tmp_path / "fog.db"
    round_ = make_round()
    calls = []

    def decide(*args):
        calls.append(args)
        return closing_decision(*args)

    async with await Database.open(path, NODE) as database:
        repository = VoteRepository(database)
        await repository.add_round(round_, received_from=NODE)
        await repository.record(make_vote(decision="confirm"), received_from=PEER)
        await repository.record(make_vote(voter_node_id="FOG-03", decision="abstain"), received_from="FOG-03")
        first = await repository.close_round(round_.round_id, decide)
        again = await repository.close_round(round_.round_id, decide)
        earlier = make_round(closes_at=T0 + timedelta(minutes=1))
        merge = await repository.add_round(earlier, received_from="FOG-02")

    async with await Database.open(path, NODE) as database:
        stored = await VoteRepository(database).get_round(round_.round_id)
        state = await scalar(database, "SELECT state || '/' || outcome FROM vote_rounds")

    assert (first.status.value, first.outcome.value, first.confirm_count, first.abstain_count) == (
        "final", "confirmed", 1, 1)
    assert again == first and len(calls) == 1
    assert merge is RoundStoreResult.KEPT
    assert stored.result == first and stored.round == round_ and not stored.is_open
    assert state == "final/confirmed"


async def test_closing_with_an_open_result_is_refused_and_rolled_back(votes):
    round_ = make_round()
    await votes.add_round(round_, received_from=NODE)

    def still_open(round_, votes_, conflicted):
        return tally_round(round_, votes_, eligible=("FOG-02", "FOG-03"), config=VotingConfig(),
                           computed_by=NODE, now=T0)

    with pytest.raises(ValueError, match="closed result"):
        await votes.close_round(round_.round_id, still_open)

    assert (await votes.get_round(round_.round_id)).is_open
    assert await votes.close_round("e" * 64, closing_decision) is None


async def test_open_rounds_and_listings(votes):
    rounds = [
        make_round(alert_id="1" * 64, opened_at=T0 + timedelta(minutes=1), closes_at=T0 + timedelta(minutes=9)),
        make_round(alert_id="2" * 64, closes_at=T0 + timedelta(minutes=2)),
        make_round(alert_id="2" * 64, round=2, opened_at=T0 + timedelta(minutes=3),
                   closes_at=T0 + timedelta(minutes=8)),
    ]
    for round_ in rounds:
        await votes.add_round(round_, received_from=NODE)
    await votes.close_round(rounds[1].round_id, closing_decision)

    assert [s.round for s in await votes.open_rounds()] == [rounds[2], rounds[0]]  # earliest deadline first
    assert [s.round.round for s in await votes.rounds_for_alert("2" * 64)] == [1, 2]
    assert [s.round for s in await votes.list_rounds(limit=2)] == [rounds[2], rounds[0]]
    assert [s.round for s in await votes.list_rounds(alert_id="1" * 64)] == [rounds[0]]


async def test_modified_vote_row_is_detected(db, votes):
    vote = make_vote(decision="reject")
    await votes.record(vote, received_from=PEER)
    async with db.transaction() as connection:
        await connection.execute("UPDATE votes SET decision = 'confirm'")

    with pytest.raises(CorruptRecordError, match="vote"):
        await votes.get(vote.vote_id)


V1_VOTES_TABLE = (
    # Schema version 1, frozen here: one revisable vote per node and alert, without rounds.
    """CREATE TABLE votes (
        alert_id      TEXT NOT NULL CHECK (length(alert_id) = 64),
        voter_node_id TEXT NOT NULL,
        decision      TEXT NOT NULL CHECK (decision IN ('confirm', 'reject', 'abstain')),
        reason        TEXT NOT NULL,
        cast_at       TEXT NOT NULL,
        revision      INTEGER NOT NULL CHECK (revision BETWEEN 0 AND 2147483647),
        content_hash  TEXT NOT NULL CHECK (length(content_hash) = 64),
        received_at   TEXT NOT NULL,
        PRIMARY KEY (alert_id, voter_node_id)
    )""",
    "CREATE INDEX idx_votes_voter ON votes (voter_node_id)",
)


async def test_version_1_database_is_upgraded_and_keeps_its_data(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="fog_agent")
    path = tmp_path / "fog.db"
    with sqlite3.connect(path) as raw:
        for statement in CORE_TABLES + V1_VOTES_TABLE:
            raw.execute(statement)
        raw.execute("INSERT INTO meta (key, value) VALUES ('node_id', ?)", (NODE,))
        raw.execute("INSERT INTO votes VALUES (?, 'FOG-02', 'confirm', '', ?, 0, ?, ?)",
                    ("a" * 64, to_db_time(T0), "b" * 64, to_db_time(T0)))
        raw.execute("PRAGMA user_version = 1")
    raw.close()

    async with await Database.open(path, NODE) as database:
        await EventRepository(database).add(event(1))
        version = await database.schema_version()
        legacy = await scalar(database, "SELECT voter_node_id || ':' || decision FROM votes_v1")
        repository = VoteRepository(database)
        inserted = await repository.record(make_vote(), received_from=PEER)
        await repository.add_round(make_round(), received_from=NODE)

    assert version == SCHEMA_VERSION == 2
    assert legacy == "FOG-02:confirm"  # old-format votes are kept, renamed
    assert inserted is VoteStoreResult.INSERTED
    assert any(r.__dict__.get("event") == "storage.migrated" for r in caplog.records)


# --- Transactions and concurrency ---------------------------------------------------


async def test_failed_transaction_rolls_back_and_releases_the_lock(db, events):
    with pytest.raises(RuntimeError, match="boom"):
        async with db.transaction() as connection:
            await connection.execute("INSERT INTO meta (key, value) VALUES ('probe', '1')")
            raise RuntimeError("boom")

    assert await scalar(db, "SELECT value FROM meta WHERE key = 'probe'") is None
    assert await events.add(event(1)) is True  # the write lock was released


async def test_cancelled_transaction_rolls_back(db, events):
    started = asyncio.Event()

    async def long_transaction():
        async with db.transaction() as connection:
            await connection.execute("INSERT INTO meta (key, value) VALUES ('cancelled', '1')")
            started.set()
            await asyncio.sleep(10)

    task = asyncio.create_task(long_transaction())
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert await scalar(db, "SELECT value FROM meta WHERE key = 'cancelled'") is None
    assert await events.add(event(1)) is True


async def test_readers_only_see_committed_data(db):
    async with db.transaction() as connection:
        await connection.execute("INSERT INTO meta (key, value) VALUES ('pending', '1')")
        assert await scalar(db, "SELECT value FROM meta WHERE key = 'pending'") is None

    assert await scalar(db, "SELECT value FROM meta WHERE key = 'pending'") == "1"


async def test_concurrent_transactions_never_interleave(db, events):
    inside = asyncio.Event()

    async def failing_writer():
        async with db.transaction() as connection:
            await connection.execute("INSERT INTO meta (key, value) VALUES ('from_a', '1')")
            inside.set()
            await asyncio.sleep(0.05)  # B tries to write meanwhile
            raise RuntimeError("A fails")

    async def other_writer():
        await inside.wait()
        return await events.add(event(1))

    results = await asyncio.gather(failing_writer(), other_writer(), return_exceptions=True)

    assert isinstance(results[0], RuntimeError) and results[1] is True
    assert await scalar(db, "SELECT value FROM meta WHERE key = 'from_a'") is None  # A rolled back alone
    assert await events.count() == 1  # B's write was not swept into A's rollback


async def test_concurrent_inserts_of_the_same_event_store_it_once(events):
    results = await asyncio.gather(*(events.add(event(1)) for _ in range(50)))

    assert results.count(True) == 1 and await events.count() == 1


async def test_concurrent_overlapping_batches(events):
    batches = [[event(i) for i in range(start, start + 30)] for start in range(0, 100, 10)]

    summaries = await asyncio.gather(*(events.add_many(batch) for batch in batches))

    assert sum(len(s.inserted) for s in summaries) == await events.count() == 120


async def test_concurrent_votes_by_one_node_in_one_round_store_exactly_one(votes):
    candidates = [make_vote(decision=d, timestamp=T0 + timedelta(seconds=i))
                  for i, d in enumerate(["confirm", "reject", "abstain"] * 7)]
    random.Random(7).shuffle(candidates)

    results = await asyncio.gather(*(votes.record(v, received_from=PEER) for v in candidates))

    assert results.count(VoteStoreResult.INSERTED) == 1
    assert results.count(VoteStoreResult.CONFLICT) == len(candidates) - 1
    assert await votes.count() == 1


async def test_reads_run_while_writes_are_in_progress(events):
    async def writer():
        for i in range(30):
            await events.add(event(i))

    async def reader():
        counts = []
        for _ in range(30):
            counts.append(await events.count())
            await asyncio.sleep(0)
        return counts

    _, counts = await asyncio.gather(writer(), reader())

    assert counts == sorted(counts) and await events.count() == 30  # monotonic, never an error


async def test_second_handle_on_the_same_file_can_write_concurrently(db, events):
    # Simulates another process (e.g. an admin tool) writing to the same database.
    async with await Database.open(db.path, NODE) as other:
        other_events = EventRepository(other)
        await asyncio.gather(
            *(events.add(event(i)) for i in range(0, 40, 2)),
            *(other_events.add(event(i)) for i in range(1, 40, 2)),
        )

    assert await events.count() == 40


# --- End to end ---------------------------------------------------------------------


async def test_pipeline_from_logs_to_stored_alerts(tmp_path, db, events, alerts):
    from tests.test_detection import _mixed_scenario

    records = SuricataCollector("tests/fixtures/suricata/eve.json", start_position="beginning").poll()
    records += ZeekCollector("tests/fixtures/zeek", start_position="beginning").poll()
    pipeline_events = EventNormalizer(NODE).normalize_batch(records).events + _mixed_scenario()

    first = await events.add_many(pipeline_events)
    raised = LocalDetector(NODE, clock=lambda: NOW).process(pipeline_events)
    stored = await alerts.add_many(raised)

    replay = await events.add_many(pipeline_events)  # e.g. after a restart
    re_raised = await alerts.add_many(LocalDetector(NODE).process(pipeline_events))

    assert len(first.inserted) == len(pipeline_events) and replay.inserted == []
    assert stored == [StoreResult.INSERTED] * len(raised) and len(raised) >= 5
    assert re_raised == [StoreResult.DUPLICATE] * len(raised)
