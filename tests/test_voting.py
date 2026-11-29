"""Collaborative voting tests: policy, engine rules, and several nodes voting over the API.

All data is synthetic (RFC 5737 documentation addresses). Nodes run in
process: their HTTP calls go through a fake network that presents each
sender's WireGuard address, and a node failure is simulated by taking its
address down. The last test runs three real nodes over loopback sockets.
"""

from __future__ import annotations

import asyncio
import random
import socket
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from pydantic import ValidationError

from fog_agent.communication import NodeContext, PeerClient, PeerRegistry, create_app
from fog_agent.config import Settings
from fog_agent.main import run_node
from fog_agent.models import (
    Alert,
    AlertAssessment,
    RoundStatus,
    SecurityEvent,
    TallyOutcome,
    Vote,
    VoteDecision,
    VoteEvidence,
    VotingRound,
    compute_alert_id,
)
from fog_agent.models.common import utc_now
from fog_agent.storage import AlertRepository, Database, EventRepository, PeerAlertRepository, VoteStoreResult
from fog_agent.voting import (
    InvalidRoundError,
    LocalEvidenceEvaluator,
    NotEligibleError,
    RoundConflictError,
    UnknownAlertError,
    VotingConfig,
    VotingEngine,
    majority_outcome,
    quorum_size,
    tally_round,
)
from tests.factories import make_alert, make_event, make_round, make_vote
from tests.fakes import FakeNetwork

NOW = datetime(2026, 11, 28, 15, 0, tzinfo=UTC)
ATTACKER = "198.51.100.23"
IPS = {"FOG-01": "10.8.0.1", "FOG-02": "10.8.0.3", "FOG-03": "10.8.0.4", "FOG-04": "10.8.0.5"}
CONFIRMED, REJECTED, INCONCLUSIVE = TallyOutcome.CONFIRMED, TallyOutcome.REJECTED, TallyOutcome.INCONCLUSIVE
PROVISIONAL, QUORUM_REACHED = RoundStatus.PROVISIONAL, RoundStatus.QUORUM_REACHED
FINAL, INSUFFICIENT = RoundStatus.FINAL, RoundStatus.INSUFFICIENT_PARTICIPATION


class Clock:
    """Wall clock shared by a test's nodes, moved forward by hand."""

    def __init__(self, now: datetime = NOW) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


class Monotonic:
    def __init__(self) -> None:
        self.value = 1000.0

    def __call__(self) -> float:
        return self.value


def alert_on(origin: str, n: int = 1, *, source: str | None = ATTACKER, at: datetime = NOW) -> Alert:
    return make_alert(
        alert_id=compute_alert_id(origin, "repeated_connections", f"{source}|{n}"),
        origin_node_id=origin, source_ip=source, created_at=at, first_seen=at - timedelta(minutes=1), last_seen=at,
    )


def http(app, *, as_ip: str) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(as_ip, 40000)),
                             base_url=f"http://{app.state.context.settings.bind_host}:8800")


def payload(model) -> dict:
    return model.model_dump(mode="json")


# --- Several in-process nodes ---------------------------------------------------------


@dataclass
class Node:
    node_id: str
    settings: Settings
    database: Database
    client: PeerClient
    network: FakeNetwork
    engine: VotingEngine
    app: object

    def call(self, *, as_node: str | None = None) -> httpx.AsyncClient:
        """HTTP client calling this node's API from ``as_node`` (default: the node itself)."""
        return http(self.app, as_ip=IPS[as_node or self.node_id])

    async def raise_alert(self, n: int = 1, **kwargs) -> Alert:
        alert = alert_on(self.node_id, n, **kwargs)
        await AlertRepository(self.database).add(alert)
        return alert


class Mesh:
    def __init__(self, nodes: dict[str, Node], clock: Clock, monotonic: Monotonic) -> None:
        self.nodes = nodes
        self.clock = clock
        self.monotonic = monotonic
        self.offline: set[str] = set()

    def __getitem__(self, node_id: str) -> Node:
        return self.nodes[node_id]

    def down(self, node_id: str) -> None:
        """The node crashes: it stops working and is unreachable."""
        self.offline.add(node_id)
        for node in self.nodes.values():
            node.network.down.add(IPS[node_id])

    def up(self, node_id: str) -> None:
        self.offline.discard(node_id)
        for node in self.nodes.values():
            node.network.down.discard(IPS[node_id])

    async def settle(self, passes: int = 4) -> None:
        """Let every running node deliver queued messages and do its voting work."""
        for _ in range(passes):
            self.monotonic.value += 1000  # offline peers become due for a retry
            for node_id, node in self.nodes.items():
                if node_id not in self.offline:
                    await node.client.flush_outbox()
                    await node.engine.tick()

    async def results(self, round_id: str) -> dict:
        return {node_id: await node.engine.result(round_id) for node_id, node in self.nodes.items()}


@pytest.fixture
async def make_mesh(tmp_path, clean_env):
    meshes: list[Mesh] = []

    async def no_sleep(seconds: float) -> None:
        return None

    async def build(node_ids=("FOG-01", "FOG-02", "FOG-03"), *, voting=None, allowlists=None) -> Mesh:
        clock, monotonic = Clock(), Monotonic()
        apps: dict[str, object] = {}
        nodes = {}
        for node_id in node_ids:
            peers = ",".join(f"{other}@{IPS[other]}:8800" for other in node_ids if other != node_id)
            settings = Settings(
                node_id=node_id, node_name=node_id.lower(), node_ip=IPS[node_id], peer_nodes=peers,
                database_path=tmp_path / f"{len(meshes)}-{node_id}.db", voting=voting or {},
                detection={"allowlist": (allowlists or {}).get(node_id, [])},
            )
            database = await Database.open(settings.database_path, node_id, clock=clock)
            registry = PeerRegistry.from_settings(settings, clock=clock, monotonic=monotonic)
            network = FakeNetwork(IPS[node_id], apps)
            client = PeerClient.from_settings(settings, registry, transport=network, sleep=no_sleep,
                                              rng=random.Random(1))
            context = NodeContext.create(settings, database, registry, peer_client=client, clock=clock)
            apps[IPS[node_id]] = app = create_app(context)
            nodes[node_id] = Node(node_id, settings, database, client, network, context.voting, app)
        mesh = Mesh(nodes, clock, monotonic)
        meshes.append(mesh)
        return mesh

    yield build
    for mesh in meshes:
        for node in mesh.nodes.values():
            await node.client.aclose()
            await node.database.close()


async def test_peers_confirm_an_alert_and_every_node_computes_the_same_final_result(make_mesh):
    mesh = await make_mesh()
    alert = await mesh["FOG-02"].raise_alert()
    corroborating = await mesh["FOG-01"].raise_alert()  # FOG-01 detected the same attacker itself

    round_ = await mesh["FOG-02"].engine.open_round(alert.alert_id)
    await mesh.settle()

    results = await mesh.results(round_.round_id)
    for node_id, result in results.items():
        assert result.computed_by == node_id  # each node counted on its own
        assert (result.status, result.outcome) == (FINAL, CONFIRMED)
        assert (result.confirm_count, result.reject_count, result.abstain_count) == (1, 0, 1)
        assert result.eligible_voters == ("FOG-01", "FOG-03") and result.quorum == 2
        assert result.closed_at < round_.closes_at  # every eligible node voted: closed early
        votes = await mesh[node_id].engine.repository.for_round(round_.round_id)
        assert [(v.voter_node_id, v.decision) for v in votes] == [
            ("FOG-01", VoteDecision.CONFIRM), ("FOG-03", VoteDecision.ABSTAIN),  # the origin does not vote
        ]
    assert votes[0].evidence.related_alert_ids == (corroborating.alert_id,)
    assert round_.initiator_node_id == "FOG-02"  # the alert's origin, not FOG-01, ran this round
    assert await mesh["FOG-02"].engine.assessment(alert) is AlertAssessment.COLLABORATIVELY_CONFIRMED
    assert alert.assessment is AlertAssessment.OBSERVED  # the alert itself never claims it


async def test_any_node_can_open_a_round_on_an_alert_it_received(make_mesh):
    mesh = await make_mesh()
    alert = await mesh["FOG-01"].raise_alert()
    await mesh["FOG-01"].client.broadcast_alert(alert)

    round_ = await mesh["FOG-03"].engine.open_round(alert.alert_id)  # FOG-03 initiates; it also votes
    await mesh.settle()

    for result in (await mesh.results(round_.round_id)).values():
        assert (result.initiator_node_id, result.origin_node_id) == ("FOG-03", "FOG-01")
        assert result.voters == ("FOG-02", "FOG-03")
        assert (result.status, result.outcome) == (FINAL, INCONCLUSIVE)  # nobody saw that attacker: all abstain


async def test_rejected_when_peers_know_the_source_as_legitimate(make_mesh):
    mesh = await make_mesh(allowlists={"FOG-01": ["198.51.100.0/24"], "FOG-03": ["198.51.100.0/24"]})
    alert = await mesh["FOG-02"].raise_alert()

    round_ = await mesh["FOG-02"].engine.open_round(alert.alert_id)
    await mesh.settle()

    result = await mesh["FOG-02"].engine.result(round_.round_id)
    assert (result.status, result.outcome, result.reject_count) == (FINAL, REJECTED, 2)
    assert await mesh["FOG-02"].engine.assessment(alert) is AlertAssessment.OBSERVED  # not upgraded


async def test_unavailable_peer_gives_insufficient_participation_then_a_new_round(make_mesh):
    mesh = await make_mesh()
    alert = await mesh["FOG-02"].raise_alert()
    mesh.down("FOG-03")

    first = await mesh["FOG-02"].engine.open_round(alert.alert_id)
    await mesh.settle()
    during = await mesh.results(first.round_id)
    mesh.clock.advance(300)  # the round's deadline (default timeout)
    activity = await mesh["FOG-02"].engine.tick()
    await mesh["FOG-01"].engine.tick()
    after = await mesh.results(first.round_id)

    assert during["FOG-02"].status is PROVISIONAL and during["FOG-02"].missing_voters == ("FOG-03",)
    for node_id in ("FOG-01", "FOG-02"):
        assert after[node_id].status is INSUFFICIENT and after[node_id].outcome is None
        assert after[node_id].voters == ("FOG-01",) and after[node_id].closed_at == first.closes_at
    assert after["FOG-03"] is None  # it never heard of the round
    assert [r.round for r in activity.reopened] == [2]  # the origin tries again
    assert await mesh["FOG-02"].engine.assessment(alert) is AlertAssessment.OBSERVED


async def test_peer_that_comes_back_during_the_round_takes_part(make_mesh):
    mesh = await make_mesh()
    alert = await mesh["FOG-02"].raise_alert()
    mesh.down("FOG-03")
    round_ = await mesh["FOG-02"].engine.open_round(alert.alert_id)
    await mesh.settle()
    assert mesh["FOG-02"].client.outbox_sizes()["FOG-03"] == 2  # the alert and the round wait for it

    mesh.clock.advance(120)
    mesh.up("FOG-03")
    await mesh.settle()

    for result in (await mesh.results(round_.round_id)).values():
        assert (result.status, result.outcome, result.voters) == (FINAL, INCONCLUSIVE, ("FOG-01", "FOG-03"))
    assert mesh["FOG-02"].client.outbox_sizes()["FOG-03"] == 0


async def test_quorum_reached_is_not_final_until_the_deadline(make_mesh):
    mesh = await make_mesh(("FOG-01", "FOG-02", "FOG-03", "FOG-04"))
    alert = await mesh["FOG-02"].raise_alert()
    await mesh["FOG-01"].raise_alert()
    mesh.down("FOG-04")

    round_ = await mesh["FOG-02"].engine.open_round(alert.alert_id)
    await mesh.settle()
    open_result = await mesh["FOG-02"].engine.result(round_.round_id)
    while_open = await mesh["FOG-02"].engine.assessment(alert)
    mesh.clock.advance(300)
    await mesh["FOG-02"].engine.tick()
    final = await mesh["FOG-02"].engine.result(round_.round_id)

    assert (open_result.status, open_result.outcome, open_result.quorum) == (QUORUM_REACHED, CONFIRMED, 2)
    assert open_result.final_outcome is None and open_result.missing_voters == ("FOG-04",)
    assert while_open is AlertAssessment.OBSERVED  # FOG-04 could still vote: not confirmed yet
    assert (final.status, final.outcome, final.voters) == (FINAL, CONFIRMED, ("FOG-01", "FOG-03"))
    assert await mesh["FOG-02"].engine.assessment(alert) is AlertAssessment.COLLABORATIVELY_CONFIRMED


async def test_quorum_failure_when_most_peers_are_down(make_mesh):
    mesh = await make_mesh(("FOG-01", "FOG-02", "FOG-03", "FOG-04"))
    alert = await mesh["FOG-02"].raise_alert()
    await mesh["FOG-01"].raise_alert()
    mesh.down("FOG-03")
    mesh.down("FOG-04")

    round_ = await mesh["FOG-02"].engine.open_round(alert.alert_id)
    await mesh.settle()
    mesh.clock.advance(300)
    await mesh["FOG-02"].engine.tick()
    result = await mesh["FOG-02"].engine.result(round_.round_id)

    # One confirmation out of three eligible voters: below the quorum of 2, so no outcome.
    assert (result.status, result.outcome, result.confirm_count) == (INSUFFICIENT, None, 1)
    assert result.missing_voters == ("FOG-03", "FOG-04")
    assert await mesh["FOG-02"].engine.assessment(alert) is AlertAssessment.OBSERVED


async def test_slow_peer_does_not_hold_up_the_round(make_mesh):
    mesh = await make_mesh(voting={"round_timeout_seconds": 60, "min_round_seconds": 10})
    alert = await mesh["FOG-02"].raise_alert()
    mesh["FOG-02"].network.script[IPS["FOG-03"]] = [httpx.ReadTimeout] * 3  # every attempt times out

    round_ = await mesh["FOG-02"].engine.open_round(alert.alert_id)
    queued = mesh["FOG-02"].client.outbox_sizes()["FOG-03"]
    await mesh["FOG-01"].engine.tick()
    mesh.clock.advance(59)
    await mesh["FOG-02"].engine.tick()
    before_deadline = await mesh["FOG-02"].engine.result(round_.round_id)
    mesh.clock.advance(1)
    activity = await mesh["FOG-02"].engine.tick()
    at_deadline = await mesh["FOG-02"].engine.result(round_.round_id)

    assert round_.duration_seconds == 60  # configurable voting timeout
    assert queued == 2  # the alert (after 3 timed-out attempts) and the round wait in the outbox
    assert before_deadline.status is PROVISIONAL
    assert at_deadline.status is INSUFFICIENT and at_deadline.voters == ("FOG-01",)
    assert [r.round for r in activity.reopened] == [2]


async def test_duplicate_votes_are_counted_once(make_mesh):
    mesh = await make_mesh()
    alert = await mesh["FOG-02"].raise_alert()
    mesh.down("FOG-03")
    round_ = await mesh["FOG-02"].engine.open_round(alert.alert_id)
    await mesh.settle()
    vote = await mesh["FOG-02"].engine.repository.vote_of(round_.round_id, "FOG-01")

    await mesh["FOG-01"].engine.rebroadcast()  # e.g. after a restart
    async with mesh["FOG-02"].call(as_node="FOG-01") as client:
        again = await client.post("/votes", json=payload(vote))

    assert (again.status_code, again.json()["status"]) == (200, "duplicate")
    result = await mesh["FOG-02"].engine.result(round_.round_id)
    assert (result.votes_counted, result.voters) == (1, ("FOG-01",))
    assert await mesh["FOG-02"].engine.repository.count() == 1


async def test_conflicting_votes_exclude_the_voter(make_mesh):
    mesh = await make_mesh()
    alert = await mesh["FOG-02"].raise_alert()
    round_ = await mesh["FOG-02"].engine.open_round(alert.alert_id)
    confirm = make_vote(alert_id=alert.alert_id, voter_node_id="FOG-01", decision="confirm", timestamp=NOW)
    reject = make_vote(alert_id=alert.alert_id, voter_node_id="FOG-01", decision="reject", timestamp=NOW)

    async with mesh["FOG-02"].call(as_node="FOG-01") as client:  # a faulty FOG-01 equivocates
        first = await client.post("/votes", json=payload(confirm))
        second = await client.post("/votes", json=payload(reject))
    await mesh["FOG-03"].engine.tick()  # FOG-03 votes; every eligible node has now been heard
    async with mesh["FOG-02"].call() as client:
        detail = (await client.get(f"/rounds/{round_.round_id}")).json()

    assert (first.status_code, second.status_code) == (201, 409)
    result = detail["result"]
    assert result["excluded_voters"] == ["FOG-01"] and result["voters"] == ["FOG-03"]
    assert result["status"] == "insufficient_participation"  # 1 counted vote, quorum 2
    assert [v["vote_id"] for v in detail["conflicting_votes"]] == [reject.vote_id]
    assert [v["vote_id"] for v in detail["votes"]] == [confirm.vote_id, detail["votes"][1]["vote_id"]]


async def test_votes_after_the_deadline_or_for_a_closed_round_are_refused(make_mesh):
    mesh = await make_mesh()
    alert = await mesh["FOG-02"].raise_alert()
    round_ = await mesh["FOG-02"].engine.open_round(alert.alert_id)
    mesh.clock.advance(301)
    late = make_vote(alert_id=alert.alert_id, voter_node_id="FOG-01", timestamp=mesh.clock.now)
    in_time = make_vote(alert_id=alert.alert_id, voter_node_id="FOG-03", timestamp=NOW + timedelta(seconds=10))

    async with mesh["FOG-02"].call(as_node="FOG-01") as client:
        cast_late = await client.post("/votes", json=payload(late))
    await mesh["FOG-02"].engine.tick()  # expires the round
    async with mesh["FOG-02"].call(as_node="FOG-03") as client:
        after_close = await client.post("/votes", json=payload(in_time))

    assert cast_late.status_code == 409 and "deadline" in cast_late.json()["detail"]
    assert after_close.status_code == 409
    assert await mesh["FOG-02"].engine.repository.for_round(round_.round_id) == []


async def test_the_origin_may_not_vote_on_its_own_alert(make_mesh):
    mesh = await make_mesh()
    alert = await mesh["FOG-02"].raise_alert()
    await mesh["FOG-02"].engine.open_round(alert.alert_id)
    own_vote = make_vote(alert_id=alert.alert_id, voter_node_id="FOG-02", timestamp=NOW)

    async with mesh["FOG-01"].call(as_node="FOG-02") as client:
        response = await client.post("/votes", json=payload(own_vote))

    assert response.status_code == 403 and "does not vote" in response.json()["detail"]


async def test_voting_works_with_every_peer_offline(make_mesh):
    mesh = await make_mesh()
    alert = await mesh["FOG-02"].raise_alert()
    mesh.down("FOG-01")
    mesh.down("FOG-03")

    round_ = await mesh["FOG-02"].engine.open_round(alert.alert_id)  # returns: unreachable peers are queued
    mesh.clock.advance(300)
    await mesh["FOG-02"].engine.tick()

    assert (await mesh["FOG-02"].engine.result(round_.round_id)).status is INSUFFICIENT


# --- API -----------------------------------------------------------------------------


async def test_a_node_opens_rounds_through_its_own_api_only(make_mesh):
    mesh = await make_mesh()
    alert = await mesh["FOG-02"].raise_alert()

    async with mesh["FOG-02"].call(as_node="FOG-01") as peer:
        by_peer = await peer.post(f"/alerts/{alert.alert_id}/rounds")
    async with mesh["FOG-02"].call() as own:
        opened = await own.post(f"/alerts/{alert.alert_id}/rounds", params={"timeout_seconds": 120})
        twice = await own.post(f"/alerts/{alert.alert_id}/rounds")
        unknown = await own.post(f"/alerts/{'f' * 64}/rounds")
        too_short = await own.post(f"/alerts/{alert.alert_id}/rounds", params={"timeout_seconds": 1})

    assert by_peer.status_code == 403
    assert opened.status_code == 201
    round_ = VotingRound.model_validate(opened.json())
    assert (round_.initiator_node_id, round_.round, round_.duration_seconds) == ("FOG-02", 1, 120)
    assert (twice.status_code, unknown.status_code, too_short.status_code) == (409, 404, 422)


async def test_rounds_can_be_listed_and_inspected(make_mesh):
    mesh = await make_mesh()
    alert = await mesh["FOG-02"].raise_alert()
    round_ = await mesh["FOG-02"].engine.open_round(alert.alert_id)
    await mesh.settle()

    async with mesh["FOG-01"].call(as_node="FOG-03") as client:
        listing = await client.get("/rounds", params={"alert_id": alert.alert_id})
        detail = await client.get(f"/rounds/{round_.round_id}")
        missing = await client.get(f"/rounds/{'e' * 64}")
        invalid = await client.get("/rounds/not-an-id")

    assert [r["round_id"] for r in listing.json()] == [round_.round_id]
    assert listing.json()[0]["computed_by"] == "FOG-01"
    assert detail.json()["result"]["status"] == "final"
    assert [Vote.model_validate(v).voter_node_id for v in detail.json()["votes"]] == ["FOG-01", "FOG-03"]
    assert (missing.status_code, invalid.status_code) == (404, 422)


def _announcement(**changes) -> dict:
    fields = {"alert_id": alert_on("FOG-02").alert_id, "origin_node_id": "FOG-02", "initiator_node_id": "FOG-03",
              "opened_at": NOW, "closes_at": NOW + timedelta(minutes=5)}
    return payload(make_round(**(fields | changes)))


@pytest.mark.parametrize(
    ("changes", "status"),
    [
        ({}, 201),
        ({"initiator_node_id": "FOG-02"}, 403),  # announced on behalf of another node
        ({"closes_at": NOW + timedelta(seconds=10)}, 422),  # shorter than min_round_seconds
        ({"closes_at": NOW + timedelta(days=2)}, 422),  # longer than max_round_seconds
        ({"opened_at": NOW - timedelta(minutes=10), "closes_at": NOW - timedelta(minutes=1)}, 422),  # closed
        ({"opened_at": NOW + timedelta(hours=1), "closes_at": NOW + timedelta(hours=2)}, 422),  # sender's clock
        ({"round": 4}, 422),  # beyond max_rounds_per_alert
        ({"origin_node_id": "FOG-09"}, 422),  # not a known node
        ({"origin_node_id": "FOG-03"}, 409),  # FOG-01 holds this alert from FOG-02
    ],
)
async def test_round_announcement_rules(make_mesh, changes, status):
    mesh = await make_mesh()
    await PeerAlertRepository(mesh["FOG-01"].database).add(alert_on("FOG-02"), received_from="FOG-02")

    async with mesh["FOG-01"].call(as_node="FOG-03") as client:
        response = await client.post("/rounds", json=_announcement(**changes))

    assert response.status_code == status, response.text


async def test_repeated_and_concurrent_announcements(make_mesh):
    mesh = await make_mesh()

    async with mesh["FOG-01"].call(as_node="FOG-03") as from_fog3, mesh["FOG-01"].call(as_node="FOG-02") as from_fog2:
        first = await from_fog3.post("/rounds", json=_announcement())
        again = await from_fog3.post("/rounds", json=_announcement())
        earlier = await from_fog2.post("/rounds", json=_announcement(
            initiator_node_id="FOG-02", closes_at=NOW + timedelta(minutes=4)))
        later = await from_fog3.post("/rounds", json=_announcement(closes_at=NOW + timedelta(minutes=6)))

    statuses = [(r.status_code, r.json()["status"]) for r in (first, again, earlier, later)]
    assert statuses == [(201, "inserted"), (200, "duplicate"), (200, "updated"), (200, "stale")]
    stored = await mesh["FOG-01"].engine.repository.get_round(first.json()["id"])
    assert (stored.round.initiator_node_id, stored.round.closes_at) == ("FOG-02", NOW + timedelta(minutes=4))


async def test_a_decided_node_opens_no_new_round_but_joins_a_peers_round(make_mesh):
    mesh = await make_mesh()
    alert = await mesh["FOG-02"].raise_alert()
    first = await mesh["FOG-02"].engine.open_round(alert.alert_id)
    await mesh.settle()

    with pytest.raises(RoundConflictError, match="final result"):
        await mesh["FOG-01"].engine.open_round(alert.alert_id)  # FOG-01 considers it decided
    # FOG-03 saw the first round differently (insufficient on its side) and opens round 2:
    # FOG-01 must take part, otherwise FOG-03 could never conclude.
    async with mesh["FOG-01"].call(as_node="FOG-03") as client:
        response = await client.post("/rounds", json=_announcement(alert_id=alert.alert_id, round=2))
    await mesh["FOG-01"].engine.tick()
    second = make_round(alert_id=alert.alert_id, round=2).round_id

    assert response.status_code == 201
    assert await mesh["FOG-01"].engine.repository.vote_of(second, "FOG-01") is not None  # it voted
    standing = await mesh["FOG-01"].engine.alert_result(alert.alert_id)
    assert (standing.round_id, standing.status) == (first.round_id, FINAL)  # its own standing is unchanged


# --- Policy (pure functions) --------------------------------------------------------


@pytest.mark.parametrize(
    ("eligible", "ratio", "expected"),
    [(1, 0.5, 1), (2, 0.5, 2), (3, 0.5, 2), (4, 0.5, 3), (5, 0.5, 3), (3, 0.0, 1), (3, 0.66, 2), (3, 0.67, 3),
     (10, 0.7, 8), (4, 0.99, 4)],
)
def test_quorum_is_a_count_strictly_above_the_ratio(eligible, ratio, expected):
    assert quorum_size(eligible, ratio) == expected


def test_quorum_needs_voters():
    with pytest.raises(ValueError, match="eligible voter"):
        quorum_size(0, 0.5)


@pytest.mark.parametrize(
    ("confirm", "reject", "ratio", "expected"),
    [(0, 0, 0.5, INCONCLUSIVE), (1, 0, 0.5, CONFIRMED), (0, 1, 0.5, REJECTED), (1, 1, 0.5, INCONCLUSIVE),
     (2, 1, 0.5, CONFIRMED), (2, 1, 0.7, INCONCLUSIVE), (3, 1, 0.7, CONFIRMED), (1, 3, 0.7, REJECTED)],
)
def test_majority_counts_decisive_votes_only(confirm, reject, ratio, expected):
    assert majority_outcome(confirm, reject, ratio) is expected


ROUND = make_round(alert_id="a" * 64, opened_at=NOW, closes_at=NOW + timedelta(minutes=5))  # origin FOG-01
VOTERS = ("FOG-02", "FOG-03", "FOG-04")


def vote(voter: str, decision: str = "confirm", **changes) -> Vote:
    return make_vote(**({"alert_id": "a" * 64, "voter_node_id": voter, "decision": decision, "timestamp": NOW}
                        | changes))


def tally(votes, *, at=NOW + timedelta(minutes=1), conflicted=(), closing=False, **config):
    return tally_round(ROUND, votes, eligible=("FOG-01", *VOTERS), config=VotingConfig(**config),
                       computed_by="FOG-02", now=at, conflicted=conflicted, closing=closing)


def test_result_goes_from_provisional_to_quorum_reached_to_final():
    one, two = [vote("FOG-02")], [vote("FOG-02"), vote("FOG-03", "abstain")]

    assert (tally([]).status, tally([]).outcome) == (PROVISIONAL, INCONCLUSIVE)
    assert (tally(one).status, tally(one).outcome) == (PROVISIONAL, CONFIRMED)  # provisional leaning
    assert (tally(two).status, tally(two).outcome) == (QUORUM_REACHED, CONFIRMED)
    final = tally(two, at=ROUND.closes_at)
    assert (final.status, final.outcome, final.closed_at) == (FINAL, CONFIRMED, ROUND.closes_at)


def test_insufficient_participation_has_no_outcome():
    result = tally([vote("FOG-02")], at=ROUND.closes_at + timedelta(hours=1))

    assert (result.status, result.outcome, result.quorum) == (INSUFFICIENT, None, 2)
    assert result.closed_at == ROUND.closes_at  # it closed at its deadline, whenever counted
    assert result.missing_voters == ("FOG-03", "FOG-04")


def test_round_closes_early_once_every_eligible_node_has_voted():
    at = NOW + timedelta(minutes=1)
    result = tally([vote("FOG-02"), vote("FOG-03", "reject"), vote("FOG-04", "reject")], at=at)

    assert (result.status, result.outcome, result.closed_at) == (FINAL, REJECTED, at)


@pytest.mark.parametrize(
    ("decisions", "expected"),
    [(("confirm", "reject"), INCONCLUSIVE), (("abstain", "abstain", "abstain"), INCONCLUSIVE),
     (("confirm", "abstain", "abstain"), CONFIRMED), (("reject", "reject", "confirm"), REJECTED)],
)
def test_abstentions_count_for_the_quorum_not_the_majority(decisions, expected):
    votes = [vote(voter, decision) for voter, decision in zip(VOTERS, decisions, strict=False)]

    assert tally(votes, closing=True).outcome is expected


def test_votes_that_do_not_count_are_ignored():
    votes = [
        vote("FOG-02"),
        make_vote(alert_id="a" * 64, voter_node_id="FOG-01", decision="reject", timestamp=NOW),  # the origin
        vote("FOG-09", "reject"),  # not a known node
        vote("FOG-03", "reject", round=2),  # another round
        vote("FOG-04", "reject", timestamp=ROUND.closes_at + timedelta(seconds=1)),  # after the deadline
    ]

    result = tally(votes, at=ROUND.closes_at)

    assert (result.voters, result.confirm_count, result.reject_count) == (("FOG-02",), 1, 0)


def test_a_voter_with_two_different_votes_is_excluded():
    result = tally([vote("FOG-02"), vote("FOG-02", "reject"), vote("FOG-03")])
    flagged = tally([vote("FOG-02"), vote("FOG-03")], conflicted=["FOG-02"])

    assert result.excluded_voters == flagged.excluded_voters == ("FOG-02",)
    assert result.voters == flagged.voters == ("FOG-03",)


def test_quorum_and_majority_are_configurable():
    votes = [vote("FOG-02"), vote("FOG-03", "reject"), vote("FOG-04")]

    assert tally(votes[:1], quorum_ratio=0.0).status is QUORUM_REACHED  # a single vote suffices
    assert tally(votes, closing=True, majority_ratio=0.7).outcome is INCONCLUSIVE  # 2 of 3 is not > 70 %


def test_voting_config_validation():
    with pytest.raises(ValidationError, match="between min_round_seconds and max_round_seconds"):
        VotingConfig(round_timeout_seconds=20, min_round_seconds=30)
    with pytest.raises(ValidationError, match="majority_ratio"):
        VotingConfig(majority_ratio=0.4)  # below half, both sides could "win"


def test_voting_settings_come_from_the_environment(settings_from_env):
    settings = settings_from_env(VOTING__ROUND_TIMEOUT_SECONDS="600", VOTING__QUORUM_RATIO="0.3",
                                 VOTING__MAX_ROUNDS_PER_ALERT="5")

    assert (settings.voting.round_timeout_seconds, settings.voting.quorum_ratio,
            settings.voting.max_rounds_per_alert) == (600, 0.3, 5)


# --- One engine, in isolation ---------------------------------------------------------


class RecordingTransport:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []

    async def broadcast_alert(self, alert):
        self.sent.append(("alert", alert.alert_id))
        return {}

    async def broadcast_round(self, round_):
        self.sent.append(("round", round_.round_id))
        return {}

    async def broadcast_vote(self, vote_):
        self.sent.append(("vote", vote_.vote_id))
        return {}


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
async def fog2_db(tmp_path, clock):
    async with await Database.open(tmp_path / "fog-02.db", "FOG-02", clock=clock) as database:
        yield database


def engine_for(database, clock, *, peers=("FOG-01", "FOG-03"), transport=None, **config) -> VotingEngine:
    return VotingEngine("FOG-02", peers, database, VotingConfig(**config), transport=transport, clock=clock)


async def received(database, origin: str = "FOG-01", **kwargs) -> Alert:
    alert = alert_on(origin, **kwargs)
    await PeerAlertRepository(database).add(alert, received_from=origin)
    return alert


async def test_open_round_refusals(fog2_db, clock):
    engine = engine_for(fog2_db, clock, max_rounds_per_alert=1)
    alert = await received(fog2_db)

    with pytest.raises(UnknownAlertError):
        await engine.open_round("f" * 64)
    with pytest.raises(InvalidRoundError):
        await engine.open_round(alert.alert_id, timeout_seconds=10**6)
    own = alert_on("FOG-02")
    await AlertRepository(fog2_db).add(own)
    with pytest.raises(NotEligibleError, match="nobody can vote"):
        await engine_for(fog2_db, clock, peers=()).open_round(own.alert_id)  # a node without peers
    round_ = await engine.open_round(alert.alert_id)
    with pytest.raises(RoundConflictError, match="already open"):
        await engine.open_round(alert.alert_id)
    clock.advance(300)
    await engine.close_expired_rounds()  # FOG-03 never voted: insufficient participation
    with pytest.raises(RoundConflictError, match="already had 1 rounds"):
        await engine.open_round(alert.alert_id)
    assert (await engine.result(round_.round_id)).status is INSUFFICIENT


async def test_origin_resends_its_alert_then_announces_the_round(fog2_db, clock):
    transport = RecordingTransport()
    engine = engine_for(fog2_db, clock, transport=transport)
    alert = alert_on("FOG-02")
    await AlertRepository(fog2_db).add(alert)

    round_ = await engine.open_round(alert.alert_id)

    assert transport.sent == [("alert", alert.alert_id), ("round", round_.round_id)]  # the origin does not vote


async def test_initiator_that_is_eligible_votes_at_once(fog2_db, clock):
    transport = RecordingTransport()
    engine = engine_for(fog2_db, clock, transport=transport)
    alert = await received(fog2_db)

    round_ = await engine.open_round(alert.alert_id)

    own = await engine.repository.vote_of(round_.round_id, "FOG-02")
    assert transport.sent == [("round", round_.round_id), ("vote", own.vote_id)]
    assert own.decision is VoteDecision.ABSTAIN and own.timestamp == NOW


async def test_a_vote_waits_for_its_alert(fog2_db, clock):
    engine = engine_for(fog2_db, clock)
    alert = alert_on("FOG-01")
    await engine.receive_round(make_round(alert_id=alert.alert_id, opened_at=NOW, closes_at=NOW + timedelta(minutes=5)),
                               sender="FOG-01")

    assert (await engine.tick()).cast == []  # nothing to evaluate yet
    await PeerAlertRepository(fog2_db).add(alert, received_from="FOG-01")
    clock.advance(30)
    cast = (await engine.tick()).cast

    assert [(v.voter_node_id, v.timestamp) for v in cast] == [("FOG-02", NOW + timedelta(seconds=30))]


async def test_a_restarted_node_never_votes_twice(fog2_db, clock):
    alert = await received(fog2_db)
    first_run = engine_for(fog2_db, clock)
    round_ = await first_run.open_round(alert.alert_id)
    vote_before = await first_run.repository.vote_of(round_.round_id, "FOG-02")

    clock.advance(60)
    transport = RecordingTransport()
    second_run = engine_for(fog2_db, clock, transport=transport)  # same database, new process
    activity = await second_run.tick()
    await second_run.rebroadcast()

    assert activity.cast == []
    assert await second_run.repository.conflicted_voters(round_.round_id) == frozenset()
    assert transport.sent == [("round", round_.round_id), ("vote", vote_before.vote_id)]  # same vote re-sent


async def test_results_persist_across_restarts(tmp_path, clock):
    path = tmp_path / "fog-02.db"
    async with await Database.open(path, "FOG-02", clock=clock) as database:
        engine = engine_for(database, clock)
        alert = await received(database)
        round_ = await engine.open_round(alert.alert_id)
        await engine.receive_vote(make_vote(alert_id=alert.alert_id, voter_node_id="FOG-03", timestamp=NOW),
                                  sender="FOG-03")
        closed = await engine.result(round_.round_id)

    clock.advance(3600)
    async with await Database.open(path, "FOG-02", clock=clock) as database:
        reopened = await engine_for(database, clock, quorum_ratio=0.9).result(round_.round_id)

    assert closed.status is FINAL and reopened == closed  # stored as computed, not recomputed


async def test_old_rounds_expire(fog2_db, clock):
    engine = engine_for(fog2_db, clock, reopen_on_insufficient_participation=False)
    short = await engine.open_round((await received(fog2_db, n=1)).alert_id, timeout_seconds=60)
    long = await engine.open_round((await received(fog2_db, n=2)).alert_id, timeout_seconds=600)

    clock.advance(61)
    activity = await engine.tick()

    assert [r.round_id for r in activity.closed] == [short.round_id]
    assert [s.round.round_id for s in await engine.repository.open_rounds()] == [long.round_id]
    assert activity.reopened == []


async def test_origin_reopens_up_to_the_round_limit(fog2_db, clock):
    engine = engine_for(fog2_db, clock, max_rounds_per_alert=2)
    alert = alert_on("FOG-02")
    await AlertRepository(fog2_db).add(alert)
    await engine.open_round(alert.alert_id)

    clock.advance(300)
    first = await engine.tick()
    clock.advance(300)
    second = await engine.tick()

    assert [r.round for r in first.reopened] == [2]
    assert second.reopened == [] and [r.status for r in second.closed] == [INSUFFICIENT]
    assert (await engine.alert_result(alert.alert_id)).round == 2


async def test_a_round_closed_by_a_late_arriving_vote_is_still_reopened(fog2_db, clock):
    engine = engine_for(fog2_db, clock)
    alert = alert_on("FOG-02")
    await AlertRepository(fog2_db).add(alert)
    await engine.open_round(alert.alert_id)
    clock.advance(301)  # deadline passed, but no maintenance pass has run yet

    # FOG-03's vote was cast in time and arrives now: recording it closes the round.
    vote = make_vote(alert_id=alert.alert_id, voter_node_id="FOG-03", timestamp=NOW + timedelta(seconds=30))
    assert await engine.receive_vote(vote, sender="FOG-03") is VoteStoreResult.INSERTED
    activity = await engine.tick()

    assert activity.closed == []  # already closed by the vote
    assert [r.round for r in activity.reopened] == [2]


async def test_only_the_origin_reopens(fog2_db, clock):
    engine = engine_for(fog2_db, clock)  # FOG-02 opened a round on FOG-01's alert
    alert = await received(fog2_db)
    await engine.open_round(alert.alert_id)

    clock.advance(300)
    activity = await engine.tick()

    assert [r.status for r in activity.closed] == [INSUFFICIENT] and activity.reopened == []


async def test_the_maintenance_loop_votes_and_survives_failures(fog2_db, clock):
    class FlakyEvaluator:
        calls = 0

        async def evaluate(self, alert):
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("synthetic evaluator failure")
            return VoteDecision.ABSTAIN, VoteEvidence(summary="synthetic")

    engine = VotingEngine("FOG-02", ["FOG-01", "FOG-03"], fog2_db, VotingConfig(maintenance_interval_seconds=0.01),
                          evaluator=FlakyEvaluator(), clock=clock)
    alert = await received(fog2_db)
    round_ = make_round(alert_id=alert.alert_id, opened_at=NOW, closes_at=NOW + timedelta(minutes=5))
    await engine.receive_round(round_, sender="FOG-01")

    task = asyncio.create_task(engine.run())
    try:
        for _ in range(200):
            if await engine.repository.vote_of(round_.round_id, "FOG-02"):
                break
            await asyncio.sleep(0.01)
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    assert (await engine.repository.vote_of(round_.round_id, "FOG-02")).decision is VoteDecision.ABSTAIN


async def test_receive_vote_checks_the_voter(fog2_db, clock):
    engine = engine_for(fog2_db, clock)
    alert = await received(fog2_db)

    with pytest.raises(NotEligibleError, match="own votes"):
        await engine.receive_vote(make_vote(alert_id=alert.alert_id, voter_node_id="FOG-03"), sender="FOG-01")
    with pytest.raises(NotEligibleError, match="not a known"):
        await engine.receive_vote(make_vote(alert_id=alert.alert_id, voter_node_id="FOG-09"), sender="FOG-09")
    with pytest.raises(NotEligibleError, match="does not vote"):  # round unknown yet: checked against the alert
        await engine.receive_vote(make_vote(alert_id=alert.alert_id, voter_node_id="FOG-01"), sender="FOG-01")
    early = make_vote(alert_id="c" * 64, voter_node_id="FOG-03")
    assert await engine.receive_vote(early, sender="FOG-03") is VoteStoreResult.INSERTED  # before round and alert


# --- How a node decides its vote ------------------------------------------------------


@pytest.fixture
async def fog3_db(tmp_path):
    async with await Database.open(tmp_path / "fog-03.db", "FOG-03") as database:
        yield database


def fog3_event(n: int, at: datetime, source: str = ATTACKER) -> SecurityEvent:
    """An ordinary, established connection seen by FOG-03 (nothing suspicious about it)."""
    return make_event(node_id="FOG-03", timestamp=at, source="zeek", event_type="zeek.conn", severity=None,
                      source_ip=source, destination_ip="10.8.0.4", source_port=40000 + n, destination_port=443,
                      raw_event={"synthetic": n, "id.orig_h": source, "conn_state": "SF"})


async def test_evaluator_confirms_with_its_own_alert_on_the_same_source(fog3_db):
    own = alert_on("FOG-03", at=NOW - timedelta(minutes=10))
    await AlertRepository(fog3_db).add(own)
    await AlertRepository(fog3_db).add(alert_on("FOG-03", 2, at=NOW - timedelta(hours=2)))  # too old
    await EventRepository(fog3_db).add(fog3_event(1, NOW))

    decision, evidence = await LocalEvidenceEvaluator(fog3_db).evaluate(alert_on("FOG-01"))

    assert decision is VoteDecision.CONFIRM
    assert evidence.related_alert_ids == (own.alert_id,) and evidence.observed_events == 1


async def test_evaluator_matches_by_event_time_not_detection_time(fog3_db):
    # FOG-03 detected the activity late (e.g. importing a backlog): its alert was
    # created now, but its evidence is from two hours ago, like the peer's alert.
    two_hours_ago = NOW - timedelta(hours=2)
    late = make_alert(alert_id=alert_on("FOG-03", 5).alert_id, origin_node_id="FOG-03", source_ip=ATTACKER,
                      created_at=NOW, first_seen=two_hours_ago - timedelta(minutes=2), last_seen=two_hours_ago)
    await AlertRepository(fog3_db).add(late)

    decision, evidence = await LocalEvidenceEvaluator(fog3_db).evaluate(alert_on("FOG-01", at=two_hours_ago))
    unrelated = await LocalEvidenceEvaluator(fog3_db).evaluate(alert_on("FOG-01", n=2, at=NOW))

    assert decision is VoteDecision.CONFIRM and evidence.related_alert_ids == (late.alert_id,)
    assert unrelated[0] is VoteDecision.ABSTAIN  # detected now, but about other activity


async def test_evaluator_rejects_allowlisted_sources(fog3_db):
    from ipaddress import ip_network

    evaluator = LocalEvidenceEvaluator(fog3_db, allowlist=[ip_network("2001:db8::/32"), ip_network("198.51.100.0/24")])
    decision, evidence = await evaluator.evaluate(alert_on("FOG-01"))

    assert decision is VoteDecision.REJECT and "198.51.100.0/24" in evidence.summary


async def test_evaluator_abstains_without_its_own_detection(fog3_db):
    events = EventRepository(fog3_db)
    for n in range(3):
        await events.add(fog3_event(n, NOW - timedelta(minutes=n)))
    await events.add(fog3_event(9, NOW, source="192.0.2.50"))  # another source

    seen = await LocalEvidenceEvaluator(fog3_db).evaluate(alert_on("FOG-01"))
    unseen = await LocalEvidenceEvaluator(fog3_db).evaluate(alert_on("FOG-01", source="203.0.113.99"))
    no_source = await LocalEvidenceEvaluator(fog3_db).evaluate(alert_on("FOG-01", source=None))

    assert seen[0] is VoteDecision.ABSTAIN and seen[1].observed_events == 3 and len(seen[1].related_event_ids) == 3
    assert "does not show the alert is wrong" in seen[1].summary  # benign-looking traffic is no refutation
    assert unseen[0] is VoteDecision.ABSTAIN and "saw no traffic" in unseen[1].summary
    assert no_source[0] is VoteDecision.ABSTAIN and "no source address" in no_source[1].summary


# --- Three real nodes over HTTP -------------------------------------------------------


def _listening_socket(ip: str) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((ip, 0))
    return sock


async def test_three_real_nodes_vote_over_http(tmp_path, clean_env):
    ips = {"FOG-01": "127.0.0.2", "FOG-02": "127.0.0.3", "FOG-03": "127.0.0.4"}
    sockets = {node: _listening_socket(ip) for node, ip in ips.items()}
    ports = {node: sock.getsockname()[1] for node, sock in sockets.items()}
    settings = {
        node: Settings(
            node_id=node, node_name=node.lower(), node_ip=ip, api_port=ports[node],
            peer_nodes=",".join(f"{o}@{ips[o]}:{ports[o]}" for o in ips if o != node),
            database_path=tmp_path / f"{node}.db", checkpoint_path=tmp_path / f"{node}-offsets.json",
            suricata_eve_path=tmp_path / node / "eve.json", zeek_log_path=tmp_path / node / "zeek",
            voting={"maintenance_interval_seconds": 0.05}, communication={"health_check_interval_seconds": 0.2},
        )
        for node, ip in ips.items()
    }
    now = utc_now()
    alert = alert_on("FOG-02", at=now)
    for node, stored in (("FOG-02", alert), ("FOG-01", alert_on("FOG-01", at=now))):  # FOG-01 saw it too
        async with await Database.open(settings[node].database_path, node) as database:
            await AlertRepository(database).add(stored)

    def client(node: str) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(local_address=ips[node]), trust_env=False,
                                 base_url=f"http://{ips[node]}:{ports[node]}", timeout=2)

    stop = asyncio.Event()
    runs = [asyncio.create_task(run_node(settings[n], sockets=[sockets[n]], stop=stop)) for n in ips]
    results = {}
    try:
        # Both alerts were stored but never put to a vote (as if the nodes had stopped
        # first): each origin publishes its own at startup. Nobody is asked to.
        deadline = time.monotonic() + 10
        while len(results) < 3 and time.monotonic() < deadline:
            for node in ips:
                try:
                    async with client(node) as own:
                        response = await own.get("/rounds", params={"alert_id": alert.alert_id})
                except httpx.HTTPError:
                    continue  # not listening yet
                if response.status_code == 200 and response.json() and response.json()[0]["status"] == "final":
                    results[node] = response.json()[0]
            await asyncio.sleep(0.05)
    finally:
        stop.set()
        await asyncio.wait_for(asyncio.gather(*runs), timeout=15)

    assert set(results) == set(ips)
    for node, result in results.items():
        assert result["computed_by"] == node and result["initiator_node_id"] == "FOG-02"
        assert (result["status"], result["outcome"], result["voters"]) == ("final", "confirmed", ["FOG-01", "FOG-03"])
