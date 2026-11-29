"""Peer-to-peer communication tests: node API, peer client, and two real nodes over HTTP.

All data is synthetic. In-process tests route requests to each node's ASGI app
while presenting the sender's WireGuard address; the last tests use real
sockets on loopback addresses (127.0.0.x).
"""

from __future__ import annotations

import asyncio
import random
import socket
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest

from fog_agent.communication import (
    NODE_HEADER,
    CommunicationConfig,
    DeliveryStatus,
    NodeContext,
    PeerClient,
    PeerRegistry,
    PeerUnavailableError,
    SourceAddressAuthenticator,
    create_app,
    server_config,
)
from fog_agent.config import Settings
from fog_agent.main import main, run_node
from fog_agent.models import compute_alert_id
from fog_agent.models.node import NodeStatus, PeerNode
from fog_agent.storage import AlertRepository, Database, PeerAlertRepository, VoteRepository
from tests.factories import T0, make_alert, make_round, make_vote
from tests.fakes import FakeNetwork

NOW = datetime(2026, 11, 28, 15, 0, tzinfo=UTC)
NODES = {"FOG-01": "10.8.0.1", "FOG-02": "10.8.0.3", "FOG-03": "10.8.0.4"}
UNKNOWN_IP = "10.8.0.99"


def alert_from(origin: str, n: int = 1, **changes):
    return make_alert(alert_id=compute_alert_id(origin, "repeated_connections", str(n)), origin_node_id=origin, **changes)


def payload(model) -> dict:
    return model.model_dump(mode="json")


@dataclass
class Node:
    settings: Settings
    database: Database
    registry: PeerRegistry
    context: NodeContext
    app: object


class ManualClock:
    def __init__(self) -> None:
        self.value = 1000.0

    def __call__(self) -> float:
        return self.value


@pytest.fixture
def monotonic():
    return ManualClock()


@pytest.fixture
async def mesh(tmp_path, clean_env, monotonic):
    """FOG-01, FOG-02 and FOG-03, each with its own database and API (in process)."""
    nodes: dict[str, Node] = {}
    for node_id, ip in NODES.items():
        peers = ",".join(f"{other}@{other_ip}:8800" for other, other_ip in NODES.items() if other != node_id)
        settings = Settings(
            node_id=node_id, node_name=node_id.lower(), node_ip=ip, peer_nodes=peers,
            database_path=tmp_path / f"{node_id}.db",
        )
        database = await Database.open(settings.database_path, node_id, clock=lambda: NOW)
        registry = PeerRegistry.from_settings(settings, clock=lambda: NOW, monotonic=monotonic)
        context = NodeContext.create(settings, database, registry, clock=lambda: NOW)
        nodes[node_id] = Node(settings, database, registry, context, create_app(context))
    yield nodes
    for node in nodes.values():
        await node.database.close()


def http(app, *, as_ip: str, headers: dict | None = None) -> httpx.AsyncClient:
    """Client calling ``app`` from ``as_ip`` (the caller's WireGuard address)."""
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=(as_ip, 40000)),
        base_url=f"http://{app.state.context.settings.bind_host}:8800",  # the Host a real client sends
        headers=headers or {},
    )


# --- API: health and nodes ----------------------------------------------------------


async def test_health_reports_node_storage_and_peers(mesh):
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        response = await client.get("/health")

    body = response.json()
    assert response.status_code == 200
    assert (body["node_id"], body["node_name"], body["status"], body["database"]) == ("FOG-01", "fog-01", "ok", "ok")
    assert body["peers_total"] == 2 and body["peers_online"] == 1  # FOG-02 just proved it is up
    assert body["started_at"] == body["checked_at"] == "2026-11-28T15:00:00Z"


async def test_this_node_may_query_its_own_api(mesh):
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-01"]) as client:
        assert (await client.get("/health")).status_code == 200


async def test_unknown_addresses_are_refused(mesh, caplog):
    async with http(mesh["FOG-01"].app, as_ip=UNKNOWN_IP) as client:
        responses = [await client.get(path) for path in ("/health", "/nodes", "/alerts")]

    assert [r.status_code for r in responses] == [403, 403, 403]
    assert any(r.__dict__.get("event") == "api.unknown_caller" for r in caplog.records)


async def test_unknown_callers_are_refused_before_their_request_is_read(mesh):
    consumed = []

    async def body():
        consumed.append(True)
        yield b"{not json" * 50_000  # invalid and oversized

    async with http(mesh["FOG-01"].app, as_ip=UNKNOWN_IP) as client:
        invalid = await client.post("/alerts", content=body(), headers={"content-type": "application/json"})
        unknown_path = await client.get("/no-such-endpoint")

    assert (invalid.status_code, invalid.json()) == (403, {"detail": "caller is not a known fog node"})
    assert unknown_path.status_code == 403  # no route discovery either
    assert consumed == []  # the body was never read, let alone parsed


async def test_claimed_identity_must_match_the_address(mesh):
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"], headers={NODE_HEADER: "FOG-03"}) as client:
        response = await client.get("/health")

    assert response.status_code == 403 and NODE_HEADER in response.json()["detail"]


async def test_health_is_degraded_when_storage_is_unavailable(mesh):
    await mesh["FOG-01"].database.close()

    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        body = (await client.get("/health")).json()

    assert (body["status"], body["database"]) == ("degraded", "unavailable")


async def test_nodes_lists_self_and_peers_with_their_status(mesh):
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-03"]) as client:
        nodes = {n["node_id"]: n for n in (await client.get("/nodes")).json()}

    assert list(nodes) == ["FOG-01", "FOG-02", "FOG-03"]
    assert nodes["FOG-01"]["is_self"] and nodes["FOG-01"]["address"] == "10.8.0.1"
    assert nodes["FOG-02"]["status"] == "unknown" and nodes["FOG-02"]["last_seen"] is None
    assert nodes["FOG-03"]["status"] == "online" and nodes["FOG-03"]["last_seen"] == "2026-11-28T15:00:00Z"


async def test_interactive_docs_are_disabled(mesh):
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        assert [(await client.get(p)).status_code for p in ("/docs", "/openapi.json")] == [404, 404]


# --- API: alerts --------------------------------------------------------------------


async def test_alert_from_its_origin_is_stored_with_receipt(mesh):
    alert = alert_from("FOG-02")

    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        response = await client.post("/alerts", json=payload(alert))

    assert response.status_code == 201 and response.json() == {"status": "inserted", "id": alert.alert_id}
    received = await PeerAlertRepository(mesh["FOG-01"].database).get(alert.alert_id)
    assert (received.alert, received.received_from, received.received_at) == (alert, "FOG-02", NOW)


async def test_duplicate_alert_is_acknowledged_without_storing_it_twice(mesh):
    alert = alert_from("FOG-02")
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        await client.post("/alerts", json=payload(alert))
        response = await client.post("/alerts", json=payload(alert))

    assert response.status_code == 200 and response.json()["status"] == "duplicate"
    assert await PeerAlertRepository(mesh["FOG-01"].database).count() == 1


async def test_changed_alert_with_the_same_id_is_a_conflict(mesh):
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        await client.post("/alerts", json=payload(alert_from("FOG-02", severity="low")))
        response = await client.post("/alerts", json=payload(alert_from("FOG-02", severity="critical")))

    assert response.status_code == 409


@pytest.mark.parametrize(("origin", "sender"), [("FOG-03", "FOG-02"), ("FOG-01", "FOG-02")])
async def test_alerts_must_be_submitted_by_their_origin(mesh, origin, sender):
    async with http(mesh["FOG-01"].app, as_ip=NODES[sender]) as client:
        response = await client.post("/alerts", json=payload(alert_from(origin)))

    assert response.status_code == 403
    assert await PeerAlertRepository(mesh["FOG-01"].database).count() == 0


async def test_a_node_does_not_submit_alerts_to_itself(mesh):
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-01"]) as client:
        response = await client.post("/alerts", json=payload(alert_from("FOG-01")))

    assert response.status_code == 403


@pytest.mark.parametrize(
    "change",
    [
        {"injected": "field"},
        {"severity": "apocalyptic"},
        {"source_ip": "999.1.1.1"},
        {"assessment": "collaboratively_confirmed_threat"},
        {"alert_id": "not-a-digest"},
    ],
)
async def test_invalid_alerts_are_rejected_by_validation(mesh, change):
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        response = await client.post("/alerts", json=payload(alert_from("FOG-02")) | change)

    assert response.status_code == 422


async def test_alert_dated_in_the_future_is_refused(mesh):
    future = NOW + timedelta(minutes=10)  # allowed skew is 5 minutes
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        response = await client.post("/alerts", json=payload(alert_from("FOG-02", created_at=future)))

    assert response.status_code == 422 and "clock skew" in response.json()["detail"]


async def test_oversized_request_bodies_are_refused(mesh):
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        declared = await client.post("/alerts", content=b"x" * 300_000, headers={"content-type": "application/json"})

        async def chunks():
            for _ in range(40):
                yield b"x" * 10_000

        streamed = await client.post("/alerts", content=chunks(), headers={"content-type": "application/json"})

    assert declared.status_code == 413 and streamed.status_code == 413


async def test_alert_listing_by_scope(mesh):
    fog01 = mesh["FOG-01"]
    await AlertRepository(fog01.database).add_many([
        alert_from("FOG-01", 1, created_at=T0),
        alert_from("FOG-01", 2, created_at=T0 + timedelta(minutes=5), source_ip="198.51.100.7"),
    ])
    await PeerAlertRepository(fog01.database).add(alert_from("FOG-02"), received_from="FOG-02")

    async with http(fog01.app, as_ip=NODES["FOG-03"]) as client:
        local = (await client.get("/alerts")).json()
        peer = (await client.get("/alerts", params={"scope": "peer"})).json()
        recent = (await client.get("/alerts", params={"since": (T0 + timedelta(minutes=1)).isoformat()})).json()
        by_ip = (await client.get("/alerts", params={"source_ip": "198.51.100.7"})).json()
        limited = (await client.get("/alerts", params={"limit": 1})).json()

    assert local["scope"] == "local" and [r["alert"]["alert_id"] for r in local["alerts"]] == [
        alert_from("FOG-01", 2).alert_id, alert_from("FOG-01", 1).alert_id,
    ]
    assert local["alerts"][0]["received_from"] is None
    assert [(r["alert"]["origin_node_id"], r["received_from"]) for r in peer["alerts"]] == [("FOG-02", "FOG-02")]
    assert len(recent["alerts"]) == len(by_ip["alerts"]) == len(limited["alerts"]) == 1


@pytest.mark.parametrize(
    "params", [{"limit": 0}, {"limit": 1001}, {"scope": "everything"}, {"since": "2026-11-28T14:05:00"}, {"source_ip": "x"}]
)
async def test_invalid_alert_queries_are_rejected(mesh, params):
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        assert (await client.get("/alerts", params=params)).status_code == 422


async def test_storage_failure_while_receiving_is_reported_as_503(mesh):
    await mesh["FOG-01"].database.close()

    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        response = await client.post("/alerts", json=payload(alert_from("FOG-02")))

    assert response.status_code == 503


# --- API: events ---------------------------------------------------------------------


async def test_events_are_listed_with_filters_and_without_raw_records(mesh):
    from fog_agent.storage import EventRepository
    from tests.factories import make_event

    base = NOW - timedelta(minutes=30)
    stored = [
        make_event(timestamp=base),
        make_event(timestamp=base + timedelta(minutes=1), destination_ip="10.8.0.9", raw_event={"n": 1}),
        make_event(timestamp=base + timedelta(minutes=2), source="zeek", event_type="zeek.conn", protocol="udp",
                   severity=None, source_ip="192.0.2.7", raw_event={"uid": "CSynth1"}),
    ]
    await EventRepository(mesh["FOG-01"].database).add_many(stored)

    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        everything = (await client.get("/events")).json()
        zeek = (await client.get("/events", params={"source": "zeek"})).json()
        by_destination = (await client.get("/events", params={"destination_ip": "10.8.0.9"})).json()
        by_filters = (await client.get("/events", params={
            "event_type": "suricata.alert", "source_ip": "203.0.113.10", "protocol": "TCP",
            "since": (base + timedelta(seconds=30)).isoformat(), "until": NOW.isoformat(), "limit": 1})).json()
        invalid = await client.get("/events", params={"source": "syslog"})
        bad_ip = await client.get("/events", params={"source_ip": "not-an-ip"})
    async with http(mesh["FOG-01"].app, as_ip=UNKNOWN_IP) as stranger:
        refused = await stranger.get("/events")

    assert everything["node_id"] == "FOG-01"
    assert [e["event_id"] for e in everything["events"]] == [e.event_id for e in reversed(stored)]  # newest first
    assert all("raw_event" not in e for e in everything["events"])  # raw sensor records stay on the node
    assert [e["source"] for e in zeek["events"]] == ["zeek"]
    assert [e["destination_ip"] for e in by_destination["events"]] == ["10.8.0.9"]
    assert [e["event_id"] for e in by_filters["events"]] == [stored[1].event_id]
    assert (invalid.status_code, bad_ip.status_code, refused.status_code) == (422, 422, 403)


# --- API: votes ---------------------------------------------------------------------


async def test_vote_reception_rules(mesh):
    alert_id = alert_from("FOG-01").alert_id

    def vote(**changes):
        return payload(make_vote(alert_id=alert_id, voter_node_id="FOG-02", **changes))

    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        first = await client.post("/votes", json=vote(decision="abstain"))
        again = await client.post("/votes", json=vote(decision="abstain"))
        changed_mind = await client.post("/votes", json=vote(decision="confirm"))
        next_round = await client.post("/votes", json=vote(decision="confirm", round=2))

    assert [(r.status_code, r.json().get("status")) for r in (first, again, next_round)] == [
        (201, "inserted"), (200, "duplicate"), (201, "inserted"),
    ]
    assert changed_mind.status_code == 409  # one vote per node and round
    stored = await VoteRepository(mesh["FOG-01"].database).vote_of(make_vote(alert_id=alert_id).round_id, "FOG-02")
    assert stored.decision.value == "abstain"


async def test_a_node_may_only_submit_its_own_votes(mesh):
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        response = await client.post("/votes", json=payload(make_vote(voter_node_id="FOG-03")))

    assert response.status_code == 403
    assert await VoteRepository(mesh["FOG-01"].database).count() == 0


async def test_vote_cast_in_the_future_is_refused(mesh):
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        response = await client.post("/votes", json=payload(make_vote(timestamp=NOW + timedelta(hours=1))))

    assert response.status_code == 422


@pytest.mark.parametrize(
    "change", [{"decision": "maybe"}, {"round": 0}, {"alert_id": "x"}, {"extra": 1}, {"decision": "reject"}]
)
async def test_invalid_votes_are_rejected_by_validation(mesh, change):
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-02"]) as client:
        assert (await client.post("/votes", json=payload(make_vote()) | change)).status_code == 422


# --- Peer client: in-process network ------------------------------------------------


@pytest.fixture
def delays():
    return []


@pytest.fixture
def network(mesh):
    return FakeNetwork(NODES["FOG-01"], {NODES[n]: mesh[n].app for n in ("FOG-02", "FOG-03")})


@pytest.fixture
async def client(mesh, network, delays):
    async def fake_sleep(seconds: float) -> None:
        delays.append(seconds)

    peer_client = PeerClient("FOG-01", mesh["FOG-01"].registry, transport=network, sleep=fake_sleep,
                             rng=random.Random(42))
    yield peer_client
    await peer_client.aclose()


def statuses(deliveries) -> dict[str, str]:
    return {node: d.status.value for node, d in deliveries.items()}


async def test_alert_is_broadcast_to_every_peer(mesh, client):
    alert = alert_from("FOG-01")

    deliveries = await client.broadcast_alert(alert)

    assert statuses(deliveries) == {"FOG-02": "delivered", "FOG-03": "delivered"}
    for peer in ("FOG-02", "FOG-03"):
        received = await PeerAlertRepository(mesh[peer].database).get(alert.alert_id)
        assert received.received_from == "FOG-01"  # identified from the sender address
        assert mesh["FOG-01"].registry.get(peer).status is NodeStatus.ONLINE


async def test_rebroadcast_is_recognised_as_duplicate(client):
    await client.broadcast_alert(alert_from("FOG-01"))

    assert statuses(await client.broadcast_alert(alert_from("FOG-01"))) == {"FOG-02": "duplicate", "FOG-03": "duplicate"}


async def test_votes_are_broadcast_once_per_round(mesh, client):
    alert_id = alert_from("FOG-02").alert_id

    first = await client.broadcast_vote(make_vote(alert_id=alert_id, voter_node_id="FOG-01"))
    again = await client.broadcast_vote(make_vote(alert_id=alert_id, voter_node_id="FOG-01"))
    other = await client.broadcast_vote(make_vote(alert_id=alert_id, voter_node_id="FOG-01", decision="reject"))

    assert statuses(first) == {"FOG-02": "delivered", "FOG-03": "delivered"}
    assert statuses(again) == {"FOG-02": "duplicate", "FOG-03": "duplicate"}
    assert statuses(other) == {"FOG-02": "conflict", "FOG-03": "conflict"}  # peers keep the first vote
    stored = await VoteRepository(mesh["FOG-03"].database).vote_of(make_vote(alert_id=alert_id).round_id, "FOG-01")
    assert stored.decision.value == "confirm"


async def test_unavailable_peer_does_not_prevent_delivery_to_the_others(mesh, client, network, delays):
    network.down.add(NODES["FOG-03"])

    deliveries = await client.broadcast_alert(alert_from("FOG-01"))

    assert statuses(deliveries) == {"FOG-02": "delivered", "FOG-03": "queued"}
    assert deliveries["FOG-03"].attempts == 3 and "connection failed" in deliveries["FOG-03"].detail
    state = mesh["FOG-01"].registry.get("FOG-03")
    assert state.status is NodeStatus.OFFLINE and "connection refused" in state.last_error
    assert client.outbox_sizes() == {"FOG-02": 0, "FOG-03": 1}
    # Two retries: 0.5 s and 1.0 s nominal, each scaled by a jitter factor in [0.5, 1].
    assert len(delays) == 2 and 0.25 <= delays[0] <= 0.5 and 0.5 <= delays[1] <= 1.0


async def test_backoff_is_exponential_and_bounded(mesh, network, delays):
    async def fake_sleep(seconds):
        delays.append(seconds)

    config = CommunicationConfig(max_attempts=7, backoff_initial_seconds=1, backoff_max_seconds=4)
    network.down.add(NODES["FOG-02"])
    async with PeerClient("FOG-01", mesh["FOG-01"].registry, config, transport=network, sleep=fake_sleep,
                          rng=random.Random(1)) as peer_client:
        await peer_client.broadcast_alert(alert_from("FOG-01"))

    nominal = [1, 2, 4, 4, 4, 4]  # doubling, capped at 4
    assert len(delays) == 6
    assert all(n * 0.5 <= d <= n for d, n in zip(delays, nominal, strict=True))


async def test_timeouts_are_retried_then_the_message_is_queued(client, network):
    network.script[NODES["FOG-02"]] = [httpx.ReadTimeout, httpx.ConnectTimeout, httpx.ReadTimeout]

    deliveries = await client.broadcast_alert(alert_from("FOG-01"))

    assert deliveries["FOG-02"].status is DeliveryStatus.QUEUED
    assert deliveries["FOG-02"].detail.startswith("timeout")
    assert deliveries["FOG-03"].status is DeliveryStatus.DELIVERED


@pytest.mark.parametrize("transient", [503, 500, 429])
async def test_transient_server_errors_are_retried(client, network, transient):
    network.script[NODES["FOG-02"]] = [transient]

    deliveries = await client.broadcast_alert(alert_from("FOG-01"))

    assert (deliveries["FOG-02"].status, deliveries["FOG-02"].attempts) == (DeliveryStatus.DELIVERED, 2)


async def test_peer_refusal_is_final_and_not_retried(mesh, delays):
    # FOG-02 does not know this sender address, so it answers 403.
    stranger = FakeNetwork(UNKNOWN_IP, {NODES["FOG-02"]: mesh["FOG-02"].app})
    async with PeerClient("FOG-01", PeerRegistry([PeerNode(node_id="FOG-02", address=NODES["FOG-02"], port=8800)]),
                          transport=stranger, sleep=lambda s: delays.append(s)) as peer_client:
        deliveries = await peer_client.broadcast_alert(alert_from("FOG-01"))

    assert (deliveries["FOG-02"].status, deliveries["FOG-02"].attempts) == (DeliveryStatus.REJECTED, 1)
    assert "403" in deliveries["FOG-02"].detail and delays == []
    assert peer_client.registry.get("FOG-02").status is NodeStatus.ONLINE  # reachable, just refusing


async def test_conflicting_version_is_reported_and_not_retried(client):
    await client.broadcast_alert(alert_from("FOG-01", severity="low"))

    deliveries = await client.broadcast_alert(alert_from("FOG-01", severity="critical"))

    assert {d.status for d in deliveries.values()} == {DeliveryStatus.CONFLICT}
    assert all(d.attempts == 1 for d in deliveries.values())


async def test_offline_peer_is_not_contacted_until_its_retry_time(client, network):
    network.down.add(NODES["FOG-03"])
    await client.broadcast_alert(alert_from("FOG-01", 1))
    calls_after_failure = network.calls_to(NODES["FOG-03"])

    deliveries = await client.broadcast_alert(alert_from("FOG-01", 2))

    assert deliveries["FOG-03"].status is DeliveryStatus.QUEUED and deliveries["FOG-03"].attempts == 0
    assert network.calls_to(NODES["FOG-03"]) == calls_after_failure  # no new timeout to wait for
    assert client.outbox_sizes()["FOG-03"] == 2


async def test_outbox_is_delivered_once_the_peer_is_back(mesh, client, network, monotonic):
    network.down.add(NODES["FOG-03"])
    for n in (1, 2):
        await client.broadcast_alert(alert_from("FOG-01", n))
    network.down.clear()

    assert await client.flush_outbox() == {}  # retry time not reached yet
    monotonic.value += 10  # first offline delay is 5 s
    assert await client.flush_outbox() == {"FOG-03": 2}

    assert client.outbox_sizes()["FOG-03"] == 0
    assert await PeerAlertRepository(mesh["FOG-03"].database).count() == 2
    assert mesh["FOG-01"].registry.get("FOG-03").status is NodeStatus.ONLINE


async def test_offline_delay_doubles_after_each_failure(mesh, client, network, monotonic):
    network.down.add(NODES["FOG-03"])
    await client.broadcast_alert(alert_from("FOG-01"))
    state = mesh["FOG-01"].registry.get("FOG-03")
    first_delay = state.retry_at - monotonic.value

    monotonic.value = state.retry_at
    await client.flush_outbox()  # still down

    assert (first_delay, state.retry_at - monotonic.value, state.consecutive_failures) == (5.0, 10.0, 2)


async def test_outbox_is_bounded(mesh, network, delays, caplog):
    network.down.add(NODES["FOG-03"])
    config = CommunicationConfig(outbox_size=2, max_attempts=1)
    async with PeerClient("FOG-01", mesh["FOG-01"].registry, config, transport=network) as peer_client:
        for n in (1, 2, 3):
            await peer_client.broadcast_alert(alert_from("FOG-01", n))
        queued = [key[1] for key in peer_client._outbox["FOG-03"]]

    assert queued == [alert_from("FOG-01", 2).alert_id, alert_from("FOG-01", 3).alert_id]
    assert any(r.__dict__.get("event") == "peer.outbox_overflow" for r in caplog.records)


async def test_queued_messages_are_kept_once_and_delivered_in_order(mesh, client, network, monotonic):
    network.down.add(NODES["FOG-03"])
    alert = alert_from("FOG-01")
    round_ = make_round(alert_id=alert.alert_id, closes_at=NOW + timedelta(minutes=5), opened_at=NOW)
    await client.broadcast_alert(alert)
    await client.broadcast_round(round_)
    await client.broadcast_round(round_)  # queued twice, kept once
    assert client.outbox_sizes()["FOG-03"] == 2

    network.down.clear()
    monotonic.value += 10
    assert await client.flush_outbox() == {"FOG-03": 2}

    stored = await VoteRepository(mesh["FOG-03"].database).get_round(round_.round_id)
    assert stored.round == round_ and stored.received_from == "FOG-01"


async def test_without_outbox_undelivered_messages_are_reported(mesh, network):
    network.down.add(NODES["FOG-03"])
    async with PeerClient("FOG-01", mesh["FOG-01"].registry, CommunicationConfig(outbox_size=0, max_attempts=1),
                          transport=network) as peer_client:
        deliveries = await peer_client.broadcast_alert(alert_from("FOG-01"))

    assert deliveries["FOG-03"].status is DeliveryStatus.UNDELIVERED


async def test_health_checks_update_peer_status(mesh, client, network):
    network.down.add(NODES["FOG-03"])

    result = await client.check_peers()

    assert result == {"FOG-02": NodeStatus.ONLINE, "FOG-03": NodeStatus.OFFLINE}
    assert mesh["FOG-01"].registry.get("FOG-02").node_name == "fog-02"


async def test_peer_answering_with_another_identity_is_marked_offline(mesh, client, network):
    from starlette.responses import Response

    async def impostor(scope, receive, send):  # another machine now answers at FOG-03's address
        async with http(mesh["FOG-02"].app, as_ip=NODES["FOG-01"]) as fog2:
            body = (await fog2.get("/health")).content
        await Response(body, media_type="application/json")(scope, receive, send)

    network.apps[NODES["FOG-03"]] = impostor

    await client.check_peers()

    state = mesh["FOG-01"].registry.get("FOG-03")
    assert state.status is NodeStatus.OFFLINE and "answers as 'FOG-02'" in state.last_error


async def test_requests_for_another_host_name_are_refused(mesh):
    # DNS rebinding: a page on evil.example whose name now resolves to the node's address.
    transport = httpx.ASGITransport(app=mesh["FOG-01"].app, client=(NODES["FOG-01"], 40000))
    async with httpx.AsyncClient(transport=transport, base_url="http://evil.example:8800") as browser:
        rebound = await browser.get("/alerts")
    async with httpx.AsyncClient(transport=transport, base_url="http://10.8.0.3:8800") as misdirected:
        other_ip = await misdirected.get("/health")
    async with http(mesh["FOG-01"].app, as_ip=NODES["FOG-01"]) as own:
        by_address = await own.get("/health")

    assert (rebound.status_code, other_ip.status_code, by_address.status_code) == (400, 400, 200)
    assert "Host" in rebound.json()["detail"]


async def test_health_checks_skip_peers_waiting_for_their_retry_time(client, network):
    network.down.add(NODES["FOG-03"])
    await client.check_peers()
    calls = network.calls_to(NODES["FOG-03"])

    await client.check_peers()

    assert network.calls_to(NODES["FOG-03"]) == calls


async def test_alerts_can_be_pulled_from_a_peer(mesh, client):
    await AlertRepository(mesh["FOG-02"].database).add_many([
        alert_from("FOG-02", 1, created_at=T0), alert_from("FOG-02", 2, created_at=T0 + timedelta(minutes=5)),
    ])

    everything = await client.fetch_alerts("FOG-02")
    recent = await client.fetch_alerts("FOG-02", since=T0 + timedelta(minutes=1))

    assert [a.alert_id for a in everything] == [alert_from("FOG-02", 2).alert_id, alert_from("FOG-02", 1).alert_id]
    assert len(recent) == 1


async def test_pulling_from_an_unavailable_peer_raises(client, network):
    network.down.add(NODES["FOG-02"])

    with pytest.raises(PeerUnavailableError, match="FOG-02"):
        await client.fetch_alerts("FOG-02")


async def test_only_own_alerts_rounds_and_votes_are_broadcast(client):
    with pytest.raises(ValueError, match="own alerts"):
        await client.broadcast_alert(alert_from("FOG-02"))
    with pytest.raises(ValueError, match="own votes"):
        await client.broadcast_vote(make_vote(voter_node_id="FOG-02"))
    with pytest.raises(ValueError, match="rounds it opened"):
        await client.broadcast_round(make_round(initiator_node_id="FOG-02"))


async def test_standalone_node_broadcasts_to_nobody():
    async with PeerClient("FOG-01", PeerRegistry([])) as peer_client:
        assert await peer_client.broadcast_alert(alert_from("FOG-01")) == {}
        assert await peer_client.check_peers() == {}


def test_client_ignores_proxy_settings_and_sends_from_node_ip(settings_from_env, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:3128")
    settings = settings_from_env(PEER_TIMEOUT_SECONDS="1.5")

    peer_client = PeerClient.from_settings(settings, PeerRegistry.from_settings(settings))

    assert peer_client.trust_env is False  # traffic for peers never leaves through a proxy
    assert peer_client.local_address == "10.8.0.1"


def test_source_address_identity_requires_distinct_addresses():
    peers = [PeerNode(node_id="FOG-02", address="127.0.0.1", port=8801)]

    with pytest.raises(ValueError, match="distinct address"):
        SourceAddressAuthenticator("FOG-01", peers[0].address, peers)


# --- Real sockets -------------------------------------------------------------------


async def test_real_network_timeout_is_enforced():
    release = asyncio.Event()

    async def never_answer(reader, writer):
        await release.wait()
        writer.close()

    server = await asyncio.start_server(never_answer, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    registry = PeerRegistry([PeerNode(node_id="FOG-02", address="127.0.0.1", port=port)])
    config = CommunicationConfig(max_attempts=2, backoff_initial_seconds=0.01, backoff_max_seconds=0.01)
    try:
        async with PeerClient("FOG-01", registry, config, timeout=0.2) as peer_client:
            started = time.monotonic()
            deliveries = await peer_client.broadcast_alert(alert_from("FOG-01"))
            elapsed = time.monotonic() - started
    finally:
        release.set()
        server.close()
        await server.wait_closed()

    assert deliveries["FOG-02"].status is DeliveryStatus.QUEUED
    assert deliveries["FOG-02"].detail.startswith("timeout") and elapsed < 2


async def test_real_connection_refused_is_handled():
    with socket.socket() as probe:  # find a port nobody listens on
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    registry = PeerRegistry([PeerNode(node_id="FOG-02", address="127.0.0.1", port=port)])

    async with PeerClient("FOG-01", registry, CommunicationConfig(max_attempts=1), timeout=1) as peer_client:
        deliveries = await peer_client.broadcast_alert(alert_from("FOG-01"))

    assert deliveries["FOG-02"].status is DeliveryStatus.QUEUED and "connection failed" in deliveries["FOG-02"].detail


def test_server_binds_to_node_ip_and_never_trusts_proxy_headers(settings_from_env):
    settings = settings_from_env(API_PORT="8800")

    config = server_config(object(), settings)

    assert (config.host, config.port) == ("10.8.0.1", 8800)
    assert config.proxy_headers is False and config.server_header is False


def test_server_refuses_wildcard_address():
    fake = SimpleNamespace(bind_host="0.0.0.0", api_port=8800)

    with pytest.raises(ValueError, match="wildcard"):
        server_config(object(), fake)


def _listening_socket(ip: str) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((ip, 0))
    return sock


async def _wait_until_up(url: str, local_address: str, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(local_address=local_address), trust_env=False) as c:
        while True:
            try:
                if (await c.get(url, timeout=1)).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            if time.monotonic() > deadline:
                raise TimeoutError(f"{url} did not come up")
            await asyncio.sleep(0.05)


async def test_two_real_nodes_exchange_an_alert_over_http(tmp_path, clean_env):
    ips = {"FOG-01": "127.0.0.2", "FOG-02": "127.0.0.3"}
    sockets = {node: _listening_socket(ip) for node, ip in ips.items()}
    ports = {node: sock.getsockname()[1] for node, sock in sockets.items()}

    def settings_for(node: str) -> Settings:
        other = next(n for n in ips if n != node)
        return Settings(node_id=node, node_name=node.lower(), node_ip=ips[node], api_port=ports[node],
                        peer_nodes=f"{other}@{ips[other]}:{ports[other]}", database_path=tmp_path / f"{node}.db",
                        checkpoint_path=tmp_path / f"{node}-offsets.json", suricata_enabled=False,
                        zeek_enabled=False, communication={"health_check_interval_seconds": 0.2})

    settings = {node: settings_for(node) for node in ips}
    stop = asyncio.Event()
    runs = [asyncio.create_task(run_node(settings[n], sockets=[sockets[n]], stop=stop)) for n in ips]
    try:
        await _wait_until_up(f"http://127.0.0.3:{ports['FOG-02']}/health", local_address="127.0.0.2")
        await _wait_until_up(f"http://127.0.0.2:{ports['FOG-01']}/health", local_address="127.0.0.3")

        registry = PeerRegistry.from_settings(settings["FOG-01"])
        async with PeerClient.from_settings(settings["FOG-01"], registry) as fog01:
            alert = alert_from("FOG-01")
            deliveries = await fog01.broadcast_alert(alert)
            peer_nodes = {}
            async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(local_address="127.0.0.2"),
                                         trust_env=False) as c:
                for _ in range(50):  # FOG-02's monitor probes FOG-01 every 0.2 s
                    peer_nodes = {n["node_id"]: n for n in (await c.get(f"http://127.0.0.3:{ports['FOG-02']}/nodes")).json()}
                    if peer_nodes["FOG-01"]["status"] == "online":
                        break
                    await asyncio.sleep(0.1)
        async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(local_address="127.0.0.9"),
                                     trust_env=False) as stranger:
            refused = await stranger.get(f"http://127.0.0.3:{ports['FOG-02']}/health")
    finally:
        stop.set()
        await asyncio.wait_for(asyncio.gather(*runs), timeout=15)

    assert deliveries["FOG-02"].status is DeliveryStatus.DELIVERED
    assert refused.status_code == 403  # unknown source address, over a real socket
    assert peer_nodes["FOG-01"]["status"] == "online"
    async with await Database.open(tmp_path / "FOG-02.db", "FOG-02") as fog02_db:
        received = await PeerAlertRepository(fog02_db).get(alert.alert_id)
    assert received.received_from == "FOG-01"  # identified from the real source address


def test_main_refuses_a_missing_configuration_file(tmp_path, capsys):
    assert main(["--env-file", str(tmp_path / "missing.env")]) == 2
    assert "configuration file not found" in capsys.readouterr().err
