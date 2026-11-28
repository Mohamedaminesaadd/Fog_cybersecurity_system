"""Node orchestration tests: complete log → event → alert → vote pipelines, failures, shutdown.

Logs are synthetic (RFC 5737 documentation addresses) and written into
temporary directories while the nodes run. In-process nodes talk through a
fake network that presents each sender's WireGuard address; the shutdown
tests use real sockets and, for signals, a real ``python -m fog_agent.main``
process.
"""

from __future__ import annotations

import asyncio
import json
import os
import signal
import socket
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest

from fog_agent import node as node_module
from fog_agent.config import Settings
from fog_agent.main import main
from fog_agent.models import AlertAssessment, RoundStatus, TallyOutcome, VoteDecision
from fog_agent.models.common import utc_now
from fog_agent.node import FogNode, NodeError
from fog_agent.storage import AlertRepository, Database, EventRepository, PeerAlertRepository, StorageError
from tests.fakes import FakeNetwork

ATTACKER = "198.51.100.77"
IPS = {"FOG-01": "10.8.0.1", "FOG-02": "10.8.0.3", "FOG-03": "10.8.0.4"}
ALL = tuple(IPS)
ROOT = Path(__file__).resolve().parent.parent

ZEEK_CONN_HEADER = [
    "#separator \\x09",
    "#set_separator\t,",
    "#empty_field\t(empty)",
    "#unset_field\t-",
    "#path\tconn",
    "#open\t2026-11-28-14-00-00",
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes"
    "\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes"
    "\tresp_pkts\tresp_ip_bytes\ttunnel_parents",
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool"
    "\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]",
]


# --- Synthetic logs -----------------------------------------------------------------


def suricata_alert(at: datetime, *, dst: str, src: str = ATTACKER, n: int = 1) -> str:
    """One EVE ``alert`` line with Suricata severity 1 (normalised to ``high``)."""
    return json.dumps({
        "timestamp": at.strftime("%Y-%m-%dT%H:%M:%S.%f") + "+0000",
        "flow_id": 2_000_000_000_000_000 + n,
        "in_iface": "eth0",
        "event_type": "alert",
        "src_ip": src, "src_port": 40000 + n, "dest_ip": dst, "dest_port": 22, "proto": "TCP",
        "alert": {"action": "allowed", "gid": 1, "signature_id": 9100001, "rev": 1,
                  "signature": "SYNTHETIC test signature", "category": "Attempted Administrator Privilege Gain",
                  "severity": 1},
    })


def zeek_failed_connection(at: datetime, n: int, *, dst: str, src: str = ATTACKER) -> str:
    """One Zeek conn.log row: a connection attempt that got no answer (S0)."""
    return "\t".join([f"{at.timestamp():.6f}", f"CSynthNode{n:04d}", src, str(50000 + n), dst, "22", "tcp",
                      "-", "-", "-", "-", "S0", "F", "T", "0", "S", "1", "60", "0", "0", "(empty)"])


def append(path: Path, lines: list[str]) -> None:
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("".join(f"{line}\n" for line in lines))


# --- Nodes --------------------------------------------------------------------------


def node_settings(tmp_path: Path, node_id: str, members=ALL, **overrides) -> Settings:
    base = tmp_path / node_id
    (base / "zeek").mkdir(parents=True, exist_ok=True)
    fields = dict(
        node_id=node_id, node_name=node_id.lower(), node_ip=IPS[node_id],
        peer_nodes=",".join(f"{other}@{IPS[other]}:8800" for other in members if other != node_id),
        database_path=base / "fog.db", checkpoint_path=base / "offsets.json",
        suricata_eve_path=base / "eve.json", zeek_log_path=base / "zeek",
        collector_start_position="beginning", collector_poll_interval=0.02, shutdown_timeout_seconds=5,
        voting={"maintenance_interval_seconds": 0.02},
        communication={"health_check_interval_seconds": 0.05, "offline_retry_initial_seconds": 0.05,
                       "offline_retry_max_seconds": 0.1, "backoff_initial_seconds": 0.01,
                       "backoff_max_seconds": 0.01},
    )
    return Settings(**(fields | overrides))


class Cluster:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.apps: dict[str, object] = {}
        self.nodes: dict[str, FogNode] = {}
        self.networks: dict[str, FakeNetwork] = {}

    def __getitem__(self, node_id: str) -> FogNode:
        return self.nodes[node_id]

    async def start(self, node_id: str, members=ALL, **overrides) -> FogNode:
        network = self.networks.setdefault(node_id, FakeNetwork(IPS[node_id], self.apps))
        node = FogNode(node_settings(self.tmp_path, node_id, members, **overrides), serve_api=False,
                       peer_transport=network)
        await node.start()
        self.apps[IPS[node_id]] = node.app
        self.nodes[node_id] = node
        return node

    async def stop(self, node_id: str) -> None:
        await self.nodes[node_id].shutdown()
        self.apps.pop(IPS[node_id], None)

    def unreachable(self, node_id: str, *, value: bool = True) -> None:
        for network in self.networks.values():
            (network.down.add if value else network.down.discard)(IPS[node_id])

    def eve(self, node_id: str) -> Path:
        return self.tmp_path / node_id / "eve.json"


@pytest.fixture
async def cluster(tmp_path, clean_env):
    cluster = Cluster(tmp_path)
    yield cluster
    for node in cluster.nodes.values():
        await node.shutdown()


async def eventually(check, *, timeout: float = 10.0):
    """Poll the coroutine function ``check`` until it returns something truthy."""
    deadline = time.monotonic() + timeout
    while True:
        result = await check()
        if result:
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not met within {timeout} s")
        await asyncio.sleep(0.02)


def own_alerts(node: FogNode):
    async def check():
        return await AlertRepository(node.database).query()
    return check


# --- Complete pipelines -------------------------------------------------------------


async def test_suricata_alert_goes_from_the_log_to_a_confirmed_vote_on_every_node(cluster):
    for node_id in ALL:
        await cluster.start(node_id)
    now = utc_now()
    append(cluster.eve("FOG-01"), [suricata_alert(now - timedelta(seconds=30), dst=IPS["FOG-01"])])
    await eventually(own_alerts(cluster["FOG-01"]))  # FOG-01 has seen this attacker itself

    append(cluster.eve("FOG-02"), [suricata_alert(now, dst=IPS["FOG-02"], n=2)])
    [alert] = await eventually(own_alerts(cluster["FOG-02"]))

    async def final_everywhere():
        results = {n: await cluster[n].voting.alert_result(alert.alert_id) for n in ALL}
        return results if all(r is not None and r.status is RoundStatus.FINAL for r in results.values()) else None

    results = await eventually(final_everywhere)
    for node_id, result in results.items():
        assert result.computed_by == node_id
        assert (result.outcome, result.voters, result.initiator_node_id) == (
            TallyOutcome.CONFIRMED, ("FOG-01", "FOG-03"), "FOG-02")
    votes = {v.voter_node_id: v.decision for v in await cluster["FOG-02"].voting.repository.for_alert(alert.alert_id)}
    assert votes == {"FOG-01": VoteDecision.CONFIRM, "FOG-03": VoteDecision.ABSTAIN}
    assert await cluster["FOG-02"].voting.assessment(alert) is AlertAssessment.COLLABORATIVELY_CONFIRMED

    fog02 = cluster["FOG-02"]
    assert (alert.rule_id, alert.origin_node_id, str(alert.source_ip)) == ("suricata_high_severity", "FOG-02", ATTACKER)
    assert await EventRepository(fog02.database).count() == 1
    for peer in ("FOG-01", "FOG-03"):
        received = await PeerAlertRepository(cluster[peer].database).get(alert.alert_id)
        assert received.received_from == "FOG-02"
    counters = fog02.counters
    assert (counters.events_stored, counters.alerts_raised, counters.alerts_published) == (1, 1, 1)


async def test_zeek_logs_raise_alerts_while_every_peer_is_offline(cluster):
    node = await cluster.start("FOG-02")  # FOG-01 and FOG-03 are configured but never start
    now = utc_now()
    rows = [zeek_failed_connection(now + timedelta(seconds=i), i, dst=IPS["FOG-02"]) for i in range(25)]
    append(cluster.tmp_path / "FOG-02" / "zeek" / "conn.log", ZEEK_CONN_HEADER + rows)

    [alert] = await eventually(own_alerts(node))
    await eventually(lambda: _true(node.peer_client.outbox_sizes() == {"FOG-01": 2, "FOG-03": 2}))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=node.app, client=(IPS["FOG-02"], 1)),
                                 base_url="http://node") as client:
        health = (await client.get("/health")).json()

    assert alert.rule_id == "repeated_connections" and alert.evidence["attempts"] == 20  # raised at the threshold
    assert await EventRepository(node.database).count() == 25
    assert health["status"] == "ok" and health["peers_online"] == 0  # offline peers do not degrade a node
    assert (await node.voting.alert_result(alert.alert_id)).status is RoundStatus.PROVISIONAL


async def _true(value):
    return value


async def test_peer_that_comes_back_receives_the_alert_and_votes(cluster):
    for node_id in ALL:
        await cluster.start(node_id)
    cluster.unreachable("FOG-03")
    append(cluster.eve("FOG-02"), [suricata_alert(utc_now(), dst=IPS["FOG-02"])])
    [alert] = await eventually(own_alerts(cluster["FOG-02"]))
    provisional = await eventually(lambda: _voted(cluster["FOG-02"], alert, ("FOG-01",)))

    cluster.unreachable("FOG-03", value=False)
    final = await eventually(lambda: _voted(cluster["FOG-02"], alert, ("FOG-01", "FOG-03")))

    assert provisional.status is RoundStatus.PROVISIONAL
    assert (final.status, final.outcome) == (RoundStatus.FINAL, TallyOutcome.INCONCLUSIVE)  # both abstained
    assert await PeerAlertRepository(cluster["FOG-03"].database).get(alert.alert_id) is not None


async def _voted(node: FogNode, alert, voters):
    result = await node.voting.alert_result(alert.alert_id)
    return result if result is not None and result.voters == voters else None


async def test_a_node_without_peers_works_alone(cluster):
    node = await cluster.start("FOG-02", members=("FOG-02",))
    append(cluster.eve("FOG-02"), [suricata_alert(utc_now(), dst=IPS["FOG-02"])])

    [alert] = await eventually(own_alerts(node))

    assert node.counters.alerts_published == 0 and node.peer_client.outbox_sizes() == {}
    assert await node.voting.alert_result(alert.alert_id) is None  # nobody to vote


async def test_alerts_are_only_shared_when_votes_are_disabled(cluster):
    await cluster.start("FOG-01")
    node = await cluster.start("FOG-02", voting={"open_rounds_for_local_alerts": False,
                                                 "maintenance_interval_seconds": 0.02})
    append(cluster.eve("FOG-02"), [suricata_alert(utc_now(), dst=IPS["FOG-02"])])
    [alert] = await eventually(own_alerts(node))

    received = await eventually(lambda: PeerAlertRepository(cluster["FOG-01"].database).get(alert.alert_id))

    assert received.received_from == "FOG-02"
    assert await node.voting.alert_result(alert.alert_id) is None


async def test_restart_resumes_from_saved_offsets_and_never_detects_twice(cluster):
    lone = ("FOG-02",)
    first = await cluster.start("FOG-02", members=lone)
    append(cluster.eve("FOG-02"), [suricata_alert(utc_now(), dst=IPS["FOG-02"])])
    await eventually(own_alerts(first))
    await cluster.stop("FOG-02")
    offsets = json.loads((cluster.tmp_path / "FOG-02" / "offsets.json").read_text())

    second = await cluster.start("FOG-02", members=lone)
    await asyncio.sleep(0.2)  # several polling rounds: nothing new to read
    append(cluster.eve("FOG-02"), [suricata_alert(utc_now(), dst=IPS["FOG-02"], src="203.0.113.5", n=2)])
    await eventually(lambda: _true(second.counters.alerts_raised == 1))
    await cluster.stop("FOG-02")

    (cluster.tmp_path / "FOG-02" / "offsets.json").unlink()  # as if offsets were lost: everything is re-read
    third = await cluster.start("FOG-02", members=lone)
    await eventually(lambda: _true(third.counters.events_duplicate == 2))
    await asyncio.sleep(0.1)

    [saved] = offsets["files"].values()
    assert saved["offset"] == len(suricata_alert(utc_now(), dst=IPS["FOG-02"])) + 1
    assert (second.counters.events_stored, second.counters.events_duplicate) == (1, 0)
    assert (third.counters.events_stored, third.counters.alerts_raised) == (0, 0)  # replays are not re-detected
    assert len(await AlertRepository(third.database).query()) == 2


async def test_storage_failures_are_retried_without_losing_the_batch(cluster, monkeypatch):
    monkeypatch.setattr(node_module, "STORAGE_RETRY_INITIAL_SECONDS", 0.05)
    node = await cluster.start("FOG-02", members=("FOG-02",))
    original, calls, problems = node.events.add_many, [], []

    async def failing_twice(events):
        calls.append(len(events))
        if len(calls) <= 2:
            problems.append(node.problems())
            raise StorageError("synthetic failure: database or disk is full")
        return await original(events)

    node.events.add_many = failing_twice
    append(cluster.eve("FOG-02"), [suricata_alert(utc_now(), dst=IPS["FOG-02"])])
    await eventually(own_alerts(node))

    assert calls == [1, 1, 1] and node.counters.storage_failures == 2
    assert problems[1] and "database or disk is full" in problems[1][0]  # reported while failing
    assert node.problems() == []
    assert await EventRepository(node.database).count() == 1


async def test_a_batch_that_could_not_be_stored_is_read_again_after_a_restart(cluster, monkeypatch):
    monkeypatch.setattr(node_module, "STORAGE_RETRY_INITIAL_SECONDS", 0.05)
    node = await cluster.start("FOG-02", members=("FOG-02",))

    async def broken(events):
        raise StorageError("synthetic failure: disk I/O error")

    node.events.add_many = broken
    append(cluster.eve("FOG-02"), [suricata_alert(utc_now(), dst=IPS["FOG-02"])])
    await eventually(lambda: _true(node.counters.storage_failures >= 2))
    await cluster.stop("FOG-02")  # shutdown while the batch is still not stored
    [saved] = json.loads((cluster.tmp_path / "FOG-02" / "offsets.json").read_text())["files"].values()

    restarted = await cluster.start("FOG-02", members=("FOG-02",))
    [alert] = await eventually(own_alerts(restarted))

    assert saved["offset"] == 0  # not committed: the line was never stored
    assert restarted.counters.events_stored == 1 and alert.rule_id == "suricata_high_severity"


async def test_a_failing_component_is_restarted_and_the_rest_keeps_running(cluster, monkeypatch):
    monkeypatch.setattr(node_module, "RESTART_DELAY_INITIAL_SECONDS", 0.05)
    node = await cluster.start("FOG-02", members=("FOG-02",))
    collector = next(c for c in node.collectors if c.name == "suricata")
    original, failures = collector.poll, [OSError("synthetic read failure")]

    def poll():
        if failures:
            raise failures.pop()
        return original()

    collector.poll = poll
    await eventually(lambda: _true(_component(node, "collector:suricata").restarts == 1))
    append(cluster.eve("FOG-02"), [suricata_alert(utc_now(), dst=IPS["FOG-02"])])
    await eventually(own_alerts(node))

    status = _component(node, "collector:suricata")
    assert (status.state, status.last_error) == ("running", "OSError: synthetic read failure")
    assert all(c.state == "running" for c in node.components() if c.name != "collector:suricata")


def _component(node: FogNode, name: str):
    return next(c for c in node.components() if c.name == name)


async def test_status_endpoint_reports_the_pipeline(cluster):
    node = await cluster.start("FOG-02", zeek_enabled=False)
    append(cluster.eve("FOG-02"), [suricata_alert(utc_now(), dst=IPS["FOG-02"]), "{not json"])
    await eventually(own_alerts(node))

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=node.app, client=(IPS["FOG-01"], 1)),
                                 base_url="http://node") as peer:
        status = (await peer.get("/status")).json()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=node.app, client=("10.8.0.99", 1)),
                                 base_url="http://node") as stranger:
        refused = await stranger.get("/status")

    assert status["node_id"] == "FOG-02" and refused.status_code == 403
    assert status["collectors"]["suricata"]["lines_read"] == 2
    assert status["collectors"]["suricata"]["malformed_lines"] == 1
    assert status["pipeline"]["events_stored"] == 1 and status["pipeline"]["alerts_raised"] == 1
    assert status["detector"]["alerts_raised"] == 1 and status["normalizer"]["normalized"] == 1
    states = {c["name"]: c["state"] for c in status["components"]}
    assert states == {"peer_monitor": "running", "voting": "running", "publisher": "running",
                      "collector:suricata": "running", "collector:zeek": "disabled"}


def test_lifecycle_settings_come_from_the_environment(settings_from_env):
    settings = settings_from_env(ZEEK_ENABLED="false", SHUTDOWN_TIMEOUT_SECONDS="20",
                                 VOTING__OPEN_ROUNDS_FOR_LOCAL_ALERTS="false")

    assert (settings.suricata_enabled, settings.zeek_enabled, settings.shutdown_timeout_seconds) == (True, False, 20)
    assert settings.voting.open_rounds_for_local_alerts is False


# --- Shutdown -----------------------------------------------------------------------


async def test_shutdown_is_bounded_when_a_peer_never_answers_and_publication_resumes(cluster):
    await cluster.start("FOG-01", members=("FOG-01", "FOG-02"))
    cluster.networks["FOG-02"] = network = FakeNetwork(IPS["FOG-02"], cluster.apps)
    network.hang.add(IPS["FOG-01"])  # requests to FOG-01 never get an answer
    node = await cluster.start("FOG-02", members=("FOG-01", "FOG-02"), shutdown_timeout_seconds=0.5)
    append(cluster.eve("FOG-02"), [suricata_alert(utc_now(), dst=IPS["FOG-02"])])
    [alert] = await eventually(own_alerts(node))
    await eventually(lambda: _true(node._publishing is not None))  # stuck sending to FOG-01

    started = time.monotonic()
    await cluster.stop("FOG-02")
    took = time.monotonic() - started
    network.hang.clear()
    await cluster.start("FOG-02", members=("FOG-01", "FOG-02"))  # the next run sends what was left

    received = await eventually(lambda: PeerAlertRepository(cluster["FOG-01"].database).get(alert.alert_id))
    assert took < 3  # 0.5 s of grace, then cancellation (the API gets at least 1 s)
    assert received.received_from == "FOG-02"
    assert all(c.state in ("stopped", "disabled") for c in node.components())


async def test_graceful_shutdown_with_a_real_api_socket(tmp_path, clean_env):
    sock = _listening_socket("127.0.0.5")
    port = sock.getsockname()[1]
    settings = node_settings(tmp_path, "FOG-02", members=("FOG-02",), node_ip="127.0.0.5", api_port=port)
    node = FogNode(settings, sockets=[sock])
    stop = asyncio.Event()
    run = asyncio.create_task(node.run(stop))
    url = f"http://127.0.0.5:{port}"
    async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(local_address="127.0.0.5"),
                                 trust_env=False, timeout=2) as client:
        await eventually(lambda: _health_ok(client, url))
        assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL  # uvicorn did not take over signals
        append(settings.suricata_eve_path, [suricata_alert(utc_now(), dst="127.0.0.5")])
        await eventually(own_alerts(node))

        started = time.monotonic()
        stop.set()
        await asyncio.wait_for(run, timeout=10)
        took = time.monotonic() - started
        with pytest.raises(httpx.ConnectError):
            await client.get(f"{url}/health")

    assert took < 2  # an idle node stops at once; shutdown_timeout_seconds (5) is only a bound
    assert all(c.state in ("stopped", "disabled") for c in node.components())
    with pytest.raises(StorageError, match="closed"):
        await EventRepository(node.database).count()
    [saved] = json.loads(settings.checkpoint_path.read_text())["files"].values()
    assert saved["offset"] == settings.suricata_eve_path.stat().st_size  # offsets saved on the way out
    await node.shutdown()  # a second call does nothing


async def test_the_node_stops_if_its_api_server_stops_unexpectedly(tmp_path, clean_env):
    sock = _listening_socket("127.0.0.5")
    settings = node_settings(tmp_path, "FOG-02", members=("FOG-02",), node_ip="127.0.0.5",
                             api_port=sock.getsockname()[1])
    node = FogNode(settings, sockets=[sock])
    run = asyncio.create_task(node.run(asyncio.Event()))  # nobody asks it to stop
    await eventually(lambda: _true(node._server is not None and node._server.started))

    node._server.should_exit = True  # the server ends on its own
    with pytest.raises(NodeError, match="API server stopped"):
        await asyncio.wait_for(run, timeout=10)

    assert all(c.state in ("stopped", "disabled") for c in node.components())
    with pytest.raises(StorageError, match="closed"):
        await EventRepository(node.database).count()


async def _health_ok(client: httpx.AsyncClient, url: str) -> bool:
    try:
        return (await client.get(f"{url}/health")).status_code == 200
    except httpx.HTTPError:
        return False


def _listening_socket(ip: str) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((ip, 0))
    return sock


async def test_a_busy_api_port_stops_startup_cleanly(tmp_path, clean_env):
    with socket.socket() as taken:
        taken.bind(("127.0.0.6", 0))
        taken.listen()
        settings = node_settings(tmp_path, "FOG-02", members=("FOG-02",), node_ip="127.0.0.6",
                                 api_port=taken.getsockname()[1])
        node = FogNode(settings)

        with pytest.raises(OSError, match="cannot listen on 127.0.0.6"):
            await node.start()

    with pytest.raises(StorageError, match="closed"):  # what was opened has been closed again
        await EventRepository(node.database).count()


def test_main_exits_with_1_when_the_node_cannot_start(tmp_path, clean_env, monkeypatch):
    monkeypatch.setattr("fog_agent.main.configure_logging", lambda *args, **kwargs: None)
    with socket.socket() as taken:
        taken.bind(("127.0.0.6", 0))
        taken.listen()
        env = _env_file(tmp_path, "127.0.0.6", taken.getsockname()[1])

        assert main(["--env-file", str(env)]) == 1


def _env_file(tmp_path: Path, ip: str, port: int) -> Path:
    base = tmp_path / "node"
    (base / "zeek").mkdir(parents=True, exist_ok=True)
    env = tmp_path / "fog-test.env"
    env.write_text("\n".join([
        "# Synthetic test node",
        "NODE_ID=FOG-02", "NODE_NAME=fog-02-test", f"NODE_IP={ip}", f"API_PORT={port}",
        f"DATABASE_PATH={base / 'fog.db'}", f"CHECKPOINT_PATH={base / 'offsets.json'}",
        f"SURICATA_EVE_PATH={base / 'eve.json'}", f"ZEEK_LOG_PATH={base / 'zeek'}",
        "COLLECTOR_START_POSITION=beginning", "COLLECTOR_POLL_INTERVAL=0.05", "LOG_LEVEL=INFO", "",
    ]))
    return env


@pytest.mark.parametrize("stop_signal", [signal.SIGTERM, signal.SIGINT])
async def test_a_real_node_process_stops_gracefully_on_a_signal(tmp_path, stop_signal):
    with socket.socket() as probe:
        probe.bind(("127.0.0.7", 0))
        port = probe.getsockname()[1]
    env = _env_file(tmp_path, "127.0.0.7", port)
    clean = {k: v for k, v in os.environ.items() if not k.upper().startswith(_SETTING_PREFIXES)}
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "fog_agent.main", "--env-file", str(env),
        cwd=ROOT, env=clean, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE,
    )
    url = f"http://127.0.0.7:{port}"
    try:
        async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(local_address="127.0.0.7"),
                                     trust_env=False, timeout=2) as client:
            await eventually(lambda: _health_ok(client, url), timeout=20)
            append(tmp_path / "node" / "eve.json", [suricata_alert(utc_now(), dst="127.0.0.7")])
            await eventually(lambda: _alerts_raised(client, url))
        process.send_signal(stop_signal)
        returncode = await asyncio.wait_for(process.wait(), timeout=20)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
    logs = [json.loads(line) for line in (await process.stderr.read()).decode().splitlines() if line.startswith("{")]
    events = [entry.get("event") for entry in logs]

    assert returncode == 0  # not killed by the signal: the node stopped by itself
    assert events.index("node.signal") < events.index("node.stopping") < events.index("node.stopped")
    assert "node.alert_raised" in events
    [saved] = json.loads((tmp_path / "node" / "offsets.json").read_text())["files"].values()
    assert saved["offset"] == (tmp_path / "node" / "eve.json").stat().st_size


_SETTING_PREFIXES = tuple(name.upper() for name in Settings.model_fields)


async def _alerts_raised(client: httpx.AsyncClient, url: str) -> bool:
    response = await client.get(f"{url}/status")
    return response.status_code == 200 and response.json()["pipeline"]["alerts_raised"] == 1
