"""Distributed failure scenarios on in-process clusters of real FogShield nodes.

Each node runs its complete pipeline (collectors on synthetic logs, storage,
detection, publication, voting, API). Peer traffic goes through a fake
network, so a node can be absent and links can be cut. A manual clock moves
time past voting deadlines without waiting. All data is synthetic.
"""

from __future__ import annotations

import asyncio
import os

import pytest

from fog_agent.models import RoundStatus, TallyOutcome, compute_round_id
from fog_agent.node import FogNode
from fog_agent.storage import AlertRepository, EventRepository, PeerAlertRepository, StorageError
from tests.cluster import (
    ALL,
    ATTACKER,
    IPS,
    Cluster,
    ManualClock,
    append,
    eventually,
    node_settings,
    suricata_alert,
    true_,
)

FINAL, INSUFFICIENT = RoundStatus.FINAL, RoundStatus.INSUFFICIENT_PARTICIPATION


@pytest.fixture
async def cluster(tmp_path, clean_env):
    cluster = Cluster(tmp_path, clock=ManualClock())
    yield cluster
    for node in cluster.nodes.values():
        await node.shutdown()


async def raise_alert(cluster: Cluster, node_id: str, *, n: int = 1, src: str = ATTACKER):
    """Write a synthetic Suricata alert into ``node_id``'s eve.json and wait for the node's alert."""
    repository = AlertRepository(cluster[node_id].database)
    known = {a.alert_id for a in await repository.query()}
    append(cluster.eve(node_id), [suricata_alert(cluster.clock(), dst=IPS[node_id], src=src, n=n)])

    async def new_alert():
        return [a for a in await repository.query() if a.alert_id not in known]

    [alert] = await eventually(new_alert)
    return alert


async def stored_round(node: FogNode, alert_id: str, number: int):
    rounds = await node.voting.repository.rounds_for_alert(alert_id)
    return next((r for r in rounds if r.round.round == number), None)


async def closed(node: FogNode, alert_id: str, number: int):
    stored = await stored_round(node, alert_id, number)
    return stored.result if stored is not None and stored.result is not None else None


async def holds_alert(node: FogNode, alert_id: str) -> bool:
    return (await PeerAlertRepository(node.database).get(alert_id)) is not None


# --- One node unavailable -------------------------------------------------------------


@pytest.mark.parametrize("down", ALL)
async def test_any_single_node_down_then_back(cluster, down):
    up = [n for n in ALL if n != down]
    for node_id in up:
        await cluster.start(node_id)
    origin, other = up

    alert = await raise_alert(cluster, origin)  # local detection does not need the absent node
    round_id = compute_round_id(alert.alert_id, 1)
    await eventually(lambda: cluster[origin].voting.repository.vote_of(round_id, other))  # it voted in time
    cluster.clock.advance(301)  # past the round's deadline
    first = await eventually(lambda: closed(cluster[origin], alert.alert_id, 1))
    on_other = await eventually(lambda: closed(cluster[other], alert.alert_id, 1))
    reopened = await eventually(lambda: stored_round(cluster[origin], alert.alert_id, 2))

    await cluster.start(down)  # it comes back: queued messages are delivered, it votes in round 2
    second = await eventually(lambda: closed(cluster[origin], alert.alert_id, 2))

    # With three nodes the origin does not vote and the quorum is 2 of 2: one absent
    # node means no result. The outcome is the same whichever node is down.
    for result in (first, on_other):
        assert (result.status, result.outcome, result.missing_voters) == (INSUFFICIENT, None, (down,))
    assert reopened.round.initiator_node_id == origin
    assert second.status is FINAL and second.voters == tuple(sorted([other, down]))
    assert await holds_alert(cluster[down], alert.alert_id)


# --- Network partition ----------------------------------------------------------------


async def test_partition_keeps_both_sides_detecting_and_converges_after_healing(cluster):
    for node_id in ALL:
        await cluster.start(node_id)
    cluster.cut({"FOG-01"}, {"FOG-02", "FOG-03"})

    lone = await raise_alert(cluster, "FOG-01")
    pair = await raise_alert(cluster, "FOG-02", n=2)
    await eventually(lambda: holds_alert(cluster["FOG-03"], pair.alert_id))
    assert not await holds_alert(cluster["FOG-02"], lone.alert_id)  # nothing crosses the partition
    cluster.clock.advance(301)
    during = [await eventually(lambda a=a, n=n: closed(cluster[n], a.alert_id, 1))
              for a, n in ((lone, "FOG-01"), (pair, "FOG-02"))]
    await eventually(lambda: stored_round(cluster["FOG-02"], pair.alert_id, 2))

    cluster.heal()

    async def final_everywhere(alert_id):
        results = [await closed(cluster[n], alert_id, 2) for n in ALL]
        return results if all(r is not None for r in results) else None

    for alert in (lone, pair):
        results = await eventually(lambda a=alert: final_everywhere(a.alert_id))
        assert {(r.status, r.outcome) for r in results} == {(FINAL, TallyOutcome.CONFIRMED)}  # same view
        assert {r.computed_by for r in results} == set(ALL)  # computed by each node on its own
    assert [r.status for r in during] == [INSUFFICIENT, INSUFFICIENT]
    for node_id in ALL:
        assert await holds_alert(cluster[node_id], lone.alert_id) or node_id == "FOG-01"


# --- Delayed messages and diverging views ---------------------------------------------


async def test_late_vote_is_refused_and_views_can_diverge_but_the_origin_still_concludes(cluster):
    for node_id in ALL:
        await cluster.start(node_id)
    cluster.networks["FOG-01"].down.add(IPS["FOG-02"])  # FOG-01 → FOG-02 only is broken

    alert = await raise_alert(cluster, "FOG-02")
    # FOG-03 hears both votes (its own and FOG-01's) and closes the round early.
    on_fog3 = await eventually(lambda: closed(cluster["FOG-03"], alert.alert_id, 1))
    cluster.clock.advance(301)
    on_origin = await eventually(lambda: closed(cluster["FOG-02"], alert.alert_id, 1))
    cluster.heal()  # FOG-01's queued vote now reaches FOG-02, after the deadline
    await eventually(lambda: true_(cluster["FOG-01"].peer_client.outbox_sizes()["FOG-02"] == 0))
    after_delivery = await closed(cluster["FOG-02"], alert.alert_id, 1)
    second = await eventually(lambda: closed(cluster["FOG-02"], alert.alert_id, 2))

    assert on_fog3.status is FINAL and on_fog3.voters == ("FOG-01", "FOG-03")
    assert on_origin.status is INSUFFICIENT and on_origin.voters == ("FOG-03",)  # a different view
    assert after_delivery == on_origin  # the late vote was refused; a closed round never changes
    assert second.status is FINAL  # FOG-03 takes part in round 2 although it had decided round 1
    assert (await cluster["FOG-03"].voting.alert_result(alert.alert_id)).round == 1  # its own standing stays


# --- Duplicates and restarts ------------------------------------------------------------


async def test_restarted_origin_resends_without_duplicating_and_the_round_completes(cluster):
    for node_id in ALL:
        await cluster.start(node_id)
    cluster.unreachable("FOG-03")
    alert = await raise_alert(cluster, "FOG-02")
    round_id = compute_round_id(alert.alert_id, 1)
    await eventually(lambda: cluster["FOG-02"].voting.repository.vote_of(round_id, "FOG-01"))

    await cluster.stop("FOG-02")  # the origin restarts while its round is open; its outbox is lost
    cluster.unreachable("FOG-03", value=False)
    await cluster.start("FOG-02")  # it re-sends the alert and the round
    result = await eventually(lambda: closed(cluster["FOG-02"], alert.alert_id, 1))

    assert result.status is FINAL and result.voters == ("FOG-01", "FOG-03")
    for peer in ("FOG-01", "FOG-03"):
        assert await PeerAlertRepository(cluster[peer].database).count() == 1  # duplicates dropped
    assert [r.round.round for r in await cluster["FOG-02"].voting.repository.rounds_for_alert(alert.alert_id)] == [1]


async def test_no_task_is_left_running_after_shutdown(cluster):
    for node_id in ALL:
        await cluster.start(node_id)
    await raise_alert(cluster, "FOG-01")

    for node_id in ALL:
        await cluster.stop(node_id)
    await asyncio.sleep(0)

    assert [t for t in asyncio.all_tasks() if t is not asyncio.current_task()] == []


# --- Log rotation ---------------------------------------------------------------------


async def test_log_rotation_while_running_loses_and_duplicates_nothing(cluster, tmp_path):
    node = await cluster.start("FOG-02", members=("FOG-02",))
    eve, events = cluster.eve("FOG-02"), EventRepository(node.database)

    def line(n: int) -> str:
        return suricata_alert(cluster.clock(), dst=IPS["FOG-02"], src=f"203.0.113.{n}", n=n)

    async def stored(count: int) -> bool:
        return await events.count() == count

    append(eve, [line(1)])
    await eventually(lambda: stored(1))
    rotated = eve.rename(eve.with_name("eve.json.1"))
    append(rotated, [line(2)])  # the sensor finishes writing the renamed file...
    append(eve, [line(3)])  # ...then writes a new one
    await eventually(lambda: stored(3))
    archive = tmp_path / "archive"
    archive.mkdir()
    rotated.rename(archive / "eve.json.1").unlink()  # e.g. compressed and removed by logrotate
    append(eve, [line(4)])
    await eventually(lambda: stored(4))
    await asyncio.sleep(0.1)

    status = await node.status_report()
    assert node.counters.events_duplicate == 0 and await events.count() == 4
    assert status.collectors["suricata"]["rotations"] == 1


# --- Database errors ------------------------------------------------------------------


async def test_a_corrupted_database_stops_startup_cleanly(tmp_path, clean_env):
    settings = node_settings(tmp_path, "FOG-02", members=("FOG-02",))
    settings.database_path.write_bytes(b"this is not an SQLite database " * 64)
    node = FogNode(settings, serve_api=False)

    with pytest.raises(StorageError, match="cannot open database"):
        await node.start()

    assert node.collectors == [] and [t for t in asyncio.all_tasks() if t is not asyncio.current_task()] == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses file permissions")
async def test_an_unwritable_database_stops_startup_cleanly(tmp_path, clean_env):
    settings = node_settings(tmp_path, "FOG-02", members=("FOG-02",))
    settings.database_path.parent.mkdir(parents=True, exist_ok=True)
    settings.database_path.parent.chmod(0o500)
    try:
        with pytest.raises(StorageError):
            await FogNode(settings, serve_api=False).start()
    finally:
        settings.database_path.parent.chmod(0o700)
