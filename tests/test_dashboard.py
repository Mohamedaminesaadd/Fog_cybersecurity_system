"""Dashboard tests: API client, data service, figures, the Streamlit app, and real nodes end to end.

All data is synthetic. The client is tested against fake transports (online,
offline, slow, invalid answers), the app with Streamlit's AppTest, and the
whole chain against three real FogShield nodes on loopback sockets.
"""

from __future__ import annotations

import asyncio
import socket
import time
from datetime import timedelta
from pathlib import Path

import httpx
import pytest

pytest.importorskip("pandas")
pytest.importorskip("plotly")
streamlit = pytest.importorskip("streamlit")

from streamlit.testing.v1 import AppTest  # noqa: E402

from fog_agent.communication.schemas import (  # noqa: E402
    AlertList,
    AlertRecord,
    ComponentStatus,
    EventList,
    EventSummary,
    HealthReport,
    StatusReport,
)
from fog_agent.config import Settings  # noqa: E402
from fog_agent.dashboard import components, data_service  # noqa: E402
from fog_agent.dashboard.api_client import (  # noqa: E402
    ApiResult,
    ClusterSnapshot,
    DashboardConfig,
    EventFilter,
    FogShieldClient,
    NodeSnapshot,
)
from fog_agent.models import compute_alert_id  # noqa: E402
from fog_agent.models.common import utc_now  # noqa: E402
from fog_agent.models.node import NodeInfo, NodeStatus, PeerNode  # noqa: E402
from fog_agent.models.votes import RoundResult, compute_round_id  # noqa: E402
from fog_agent.node import FogNode  # noqa: E402
from tests.cluster import append, eventually, suricata_alert  # noqa: E402
from tests.factories import make_alert  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
APP = str(REPO / "fog_agent" / "dashboard" / "app.py")
NOW = utc_now().replace(microsecond=0)
NODES = (PeerNode.parse("FOG-01@10.8.0.1:8800"), PeerNode.parse("FOG-02@10.8.0.3:8800"),
         PeerNode.parse("FOG-03@10.8.0.4:8800"))


# --- Synthetic answers --------------------------------------------------------------------


def health(node_id: str, **changes) -> HealthReport:
    fields = dict(node_id=node_id, node_name=node_id.lower(), status="ok", version="0.1.0", started_at=NOW,
                  checked_at=NOW, uptime_seconds=60.0, database="ok", peers_online=2, peers_total=2)
    return HealthReport(**(fields | changes))


def status(node_id: str, storage: dict[str, int] | None = None) -> StatusReport:
    return StatusReport(
        node_id=node_id, node_name=node_id.lower(), version="0.1.0", started_at=NOW, checked_at=NOW,
        uptime_seconds=60.0,
        components=[ComponentStatus(name="collector:suricata", state="running"),
                    ComponentStatus(name="collector:zeek", state="disabled"),
                    ComponentStatus(name="voting", state="running")],
        collectors={"suricata": {"lines_read": 10, "malformed_lines": 1, "rotations": 0}},
        pipeline={"events_stored": 9}, normalizer={"normalized": 9}, detector={"alerts_raised": 1},
        publish_queue=0, peers_online=2, peers_total=2,
        storage=storage if storage is not None else {"events": 9, "alerts": 1, "peer_alerts": 2,
                                                     "voting_rounds": 1, "votes": 2},
    )


def alert_of(origin: str, n: int = 1):
    return make_alert(alert_id=compute_alert_id(origin, "repeated_connections", f"x{n}"), origin_node_id=origin,
                      created_at=NOW, first_seen=NOW, last_seen=NOW)


def round_result(alert_id: str, origin: str, computed_by: str, *, status_: str = "final",
                 outcome: str | None = "confirmed", confirm: int = 1, abstain: int = 1, round_: int = 1) -> RoundResult:
    voters = tuple(sorted(n.node_id for n in NODES if n.node_id != origin))
    counted = voters[: confirm + abstain]
    closed = status_ in ("final", "insufficient_participation")
    return RoundResult(
        round_id=compute_round_id(alert_id, round_), alert_id=alert_id, round=round_, origin_node_id=origin,
        initiator_node_id=origin, computed_by=computed_by, status=status_, outcome=outcome, confirm_count=confirm,
        reject_count=0, abstain_count=abstain, eligible_voters=voters, quorum=2, voters=counted,
        opened_at=NOW, closes_at=NOW + timedelta(minutes=5), closed_at=NOW + timedelta(minutes=1) if closed else None,
        computed_at=NOW,
    )


def peers_of(node_id: str, offline: tuple[str, ...] = ()) -> list[NodeInfo]:
    return [NodeInfo(node_id=n.node_id, address=n.address, port=n.port, is_self=n.node_id == node_id,
                     status=NodeStatus.OFFLINE if n.node_id in offline else NodeStatus.ONLINE, last_seen=NOW)
            for n in NODES]


def ok(node: PeerNode, path: str, data) -> ApiResult:
    return ApiResult(node.node_id, path, data=data, status_code=200, latency_ms=12.5, fetched_at=NOW)


def failed(node: PeerNode, path: str, error: str = "unreachable: ConnectError") -> ApiResult:
    return ApiResult(node.node_id, path, error=error, fetched_at=NOW)


def node_snapshot(node: PeerNode, *, online: bool = True, alerts=(), rounds=(), storage=None) -> NodeSnapshot:
    if not online:
        return NodeSnapshot(node, *(failed(node, p) for p in ("/health", "/nodes", "/status", "/alerts", "/rounds")))
    return NodeSnapshot(
        node,
        ok(node, "/health", health(node.node_id)),
        ok(node, "/nodes", peers_of(node.node_id)),
        ok(node, "/status", status(node.node_id, storage)),
        ok(node, "/alerts", AlertList(node_id=node.node_id, scope="local",
                                      alerts=[AlertRecord(alert=a) for a in alerts])),
        ok(node, "/rounds", list(rounds)),
    )


def cluster_snapshot(*, offline: tuple[str, ...] = (), empty: bool = False) -> ClusterSnapshot:
    alert = alert_of("FOG-02")
    nodes = []
    for node in NODES:
        if node.node_id in offline:
            nodes.append(node_snapshot(node, online=False))
        elif empty:
            nodes.append(node_snapshot(node, storage={"events": 0, "alerts": 0, "peer_alerts": 0,
                                                      "voting_rounds": 0, "votes": 0}))
        else:
            own = [alert] if node.node_id == "FOG-02" else []
            rounds = [round_result(alert.alert_id, "FOG-02", node.node_id)]
            nodes.append(node_snapshot(node, alerts=own, rounds=rounds))
    return ClusterSnapshot(nodes=tuple(nodes), taken_at=NOW)


# --- Configuration --------------------------------------------------------------------------


def test_default_configuration_monitors_the_three_deployed_nodes():
    config = DashboardConfig.from_env({})

    assert [(n.node_id, str(n.address), n.port) for n in config.nodes] == [
        ("FOG-01", "10.8.0.1", 8800), ("FOG-02", "10.8.0.3", 8800), ("FOG-03", "10.8.0.4", 8800)]
    assert config.source_address is None and config.timeout == 3.0


def test_configuration_from_a_node_env_file_uses_that_nodes_identity(tmp_path):
    env = tmp_path / "fog.env"
    env.write_text("NODE_ID=FOG-02\nNODE_NAME=fog-02\nNODE_IP=10.8.0.3\n"
                   "PEER_NODES=FOG-03@10.8.0.4:8800,FOG-01@10.8.0.1:8800\n")

    config = DashboardConfig.from_env({"FOGSHIELD_DASHBOARD_ENV_FILE": str(env), "FOGSHIELD_DASHBOARD_TIMEOUT": "1.5"})

    assert [n.node_id for n in config.nodes] == ["FOG-01", "FOG-02", "FOG-03"]
    assert config.source_address == "10.8.0.3" and config.timeout == 1.5  # reads as FOG-02


@pytest.mark.parametrize(
    "environ",
    [
        {"FOGSHIELD_DASHBOARD_NODES": "FOG-01@8.8.8.8:8800"},  # public address
        {"FOGSHIELD_DASHBOARD_NODES": "FOG-01@10.8.0.1:8800,FOG-01@10.8.0.3:8800"},  # listed twice
        {"FOGSHIELD_DASHBOARD_NODES": "nonsense"},
        {"FOGSHIELD_DASHBOARD_TIMEOUT": "0"},
        {"FOGSHIELD_DASHBOARD_REFRESH_SECONDS": "0"},
    ],
)
def test_invalid_configuration_is_refused(environ):
    with pytest.raises(ValueError):
        DashboardConfig.from_env(environ)


# --- API client ---------------------------------------------------------------------------


class FakeNodes(httpx.BaseTransport):
    """Answers like fog nodes, by host. ``down``: refused; ``slow``: times out; ``invalid``: garbage."""

    def __init__(self, *, down=(), slow=(), invalid=(), forbidden=(), delay: float = 0.0) -> None:
        self.down, self.slow, self.invalid, self.forbidden = set(down), set(slow), set(invalid), set(forbidden)
        self.delay = delay
        self.requests: list[httpx.Request] = []
        self.by_host = {str(n.address): n.node_id for n in NODES}

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.delay:
            time.sleep(self.delay)
        node_id = self.by_host[request.url.host]
        if node_id in self.down:
            raise httpx.ConnectError("connection refused", request=request)
        if node_id in self.slow:
            raise httpx.ReadTimeout("timed out", request=request)
        if node_id in self.forbidden:
            return httpx.Response(403, json={"detail": "caller is not a known fog node"})
        if node_id in self.invalid:
            return httpx.Response(200, content=b'{"unexpected": true}')
        path = request.url.path
        if path == "/health":
            return httpx.Response(200, content=health(node_id).model_dump_json())
        if path == "/nodes":
            return httpx.Response(200, json=[p.model_dump(mode="json") for p in peers_of(node_id)])
        if path == "/status":
            return httpx.Response(200, content=status(node_id).model_dump_json())
        if path == "/alerts":
            alerts = [alert_of(node_id)]
            return httpx.Response(200, content=AlertList(node_id=node_id, scope="local", alerts=[
                AlertRecord(alert=a) for a in alerts]).model_dump_json())
        if path == "/rounds":
            return httpx.Response(200, json=[round_result(alert_of(node_id).alert_id, node_id, node_id)
                                             .model_dump(mode="json")])
        if path == "/events":
            event = EventSummary(event_id="e" * 64, node_id=node_id, timestamp=NOW, source="suricata",
                                 event_type="suricata.alert", source_ip="203.0.113.10", destination_ip="10.8.0.1",
                                 protocol="tcp")
            return httpx.Response(200, content=EventList(node_id=node_id, events=[event]).model_dump_json())
        return httpx.Response(404, json={"detail": "Not Found"})


def client_for(transport: httpx.BaseTransport, **config) -> FogShieldClient:
    return FogShieldClient(DashboardConfig(NODES, **config), transport=transport)


def test_snapshot_of_online_nodes_validates_every_answer():
    transport = FakeNodes()
    with client_for(transport) as client:
        snapshot = client.snapshot()

    assert all(n.online and n.status.ok and n.alerts.ok and n.rounds.ok for n in snapshot.nodes)
    assert [n.health.data.node_id for n in snapshot.nodes] == ["FOG-01", "FOG-02", "FOG-03"]
    assert all(n.health.latency_ms is not None for n in snapshot.nodes)
    assert {r.method for r in transport.requests} == {"GET"}  # read-only
    assert all("x-fogshield-node" not in r.headers for r in transport.requests)  # claims no node identity


def test_offline_slow_and_broken_nodes_do_not_affect_the_others():
    transport = FakeNodes(down={"FOG-01"}, slow={"FOG-03"})
    with client_for(transport) as client:
        snapshot = client.snapshot()
    fog1, fog2, fog3 = snapshot.nodes

    assert not fog1.online and fog1.health.error.startswith("unreachable")
    assert not fog3.online and fog3.health.error == "timeout"
    assert fog2.online and fog2.alerts.ok and fog2.rounds.ok


@pytest.mark.parametrize(("kind", "expected"), [("invalid", "invalid response"),
                                                 ("forbidden", "HTTP 403: caller is not a known fog node")])
def test_invalid_and_refused_answers_are_reported_not_trusted(kind, expected):
    with client_for(FakeNodes(**{kind: {"FOG-02"}})) as client:
        result = client.health(NODES[1])

    assert not result.ok and result.data is None and expected in result.error


def test_missing_status_endpoint_is_a_partial_failure():
    class NoStatus(FakeNodes):
        def handle_request(self, request):
            if request.url.path == "/status":
                return httpx.Response(404, json={"detail": "this API is not run by a node pipeline"})
            return super().handle_request(request)

    with client_for(NoStatus()) as client:
        node = client.snapshot().nodes[0]

    assert node.online and not node.status.ok and "404" in node.status.error


def test_nodes_are_queried_in_parallel():
    with client_for(FakeNodes(delay=0.2)) as client:
        started = time.monotonic()
        client.snapshot()
        took = time.monotonic() - started

    assert took < 1.5  # 15 requests of 0.2 s each: about 3 s if they were sequential


def test_event_filters_are_sent_to_each_node():
    transport = FakeNodes()
    event_filter = EventFilter(source="zeek", event_type="zeek.conn", source_ip="192.0.2.7", protocol="udp",
                               destination_ip="10.8.0.3", since=NOW - timedelta(hours=1), limit=5000)
    with client_for(transport) as client:
        results = client.all_events(list(NODES), event_filter)

    params = dict(transport.requests[0].url.params)
    assert params == {"limit": "1000", "source": "zeek", "event_type": "zeek.conn", "source_ip": "192.0.2.7",
                      "destination_ip": "10.8.0.3", "protocol": "udp",
                      "since": (NOW - timedelta(hours=1)).isoformat()}
    assert [r.data.node_id for r in results] == ["FOG-01", "FOG-02", "FOG-03"]


def test_real_timeouts_are_enforced():
    with socket.socket() as server:  # accepts connections, never answers
        server.bind(("127.0.0.1", 0))
        server.listen()
        node = PeerNode.parse(f"FOG-01@127.0.0.1:{server.getsockname()[1]}")
        with FogShieldClient(DashboardConfig((node,), timeout=0.3)) as client:
            started = time.monotonic()
            result = client.health(node)
            took = time.monotonic() - started

    assert result.error == "timeout" and took < 2


# --- Data service ---------------------------------------------------------------------------


def test_overview_counts_reachable_nodes_and_distinct_rounds():
    metrics = data_service.overview(cluster_snapshot(offline=("FOG-03",)))

    assert (metrics.configured_nodes, metrics.online_nodes, metrics.offline_nodes) == (3, 2, ["FOG-03"])
    assert (metrics.reporting_nodes, metrics.not_reporting) == (["FOG-01", "FOG-02"], ["FOG-03"])
    assert (metrics.events, metrics.alerts, metrics.peer_alerts) == (18, 2, 4)  # two nodes' counters
    assert metrics.rounds == 1  # the same round seen by two nodes counts once
    assert metrics.final_outcomes == {"confirmed": 1}


def test_overview_when_every_node_is_offline():
    metrics = data_service.overview(cluster_snapshot(offline=("FOG-01", "FOG-02", "FOG-03")))

    assert (metrics.online_nodes, metrics.events, metrics.rounds, metrics.reporting_nodes) == (0, 0, 0, [])


def test_empty_histories_give_empty_tables_with_columns():
    snapshot = cluster_snapshot(empty=True)

    for frame, columns in ((data_service.events_frame([]), data_service.EVENT_COLUMNS),
                           (data_service.alerts_frame(snapshot), data_service.ALERT_COLUMNS),
                           (data_service.voting_frame(snapshot), data_service.VOTING_COLUMNS)):
        assert frame.empty and list(frame.columns) == columns


def test_alerts_show_their_collaborative_status():
    frame = data_service.alerts_frame(cluster_snapshot())

    [row] = frame.to_dict("records")
    assert (row["origin"], row["attack_type"], row["severity"]) == ("FOG-02", "repeated_connections", "medium")
    assert row["collaborative_status"] == "final: confirmed"
    assert row["assessment"] == "collaboratively_confirmed_threat"


@pytest.mark.parametrize(
    ("rounds", "expected"),
    [
        ([], "not put to a vote"),
        ([("provisional", "confirmed", 1)], "provisional (round 1)"),
        ([("insufficient_participation", None, 1)], "insufficient participation (round 1)"),
        ([("insufficient_participation", None, 1), ("quorum_reached", "confirmed", 2)], "quorum reached (round 2)"),
        ([("final", "rejected", 1), ("provisional", "confirmed", 2)], "final: rejected"),
    ],
)
def test_collaborative_status_of_an_alert(rounds, expected):
    alert = alert_of("FOG-02")
    results = [round_result(alert.alert_id, "FOG-02", "FOG-02", status_=s, outcome=o, round_=n,
                            abstain=0 if s == "insufficient_participation" else 1)
               for s, o, n in rounds]

    assert data_service.collaborative_status(results) == expected


def test_voting_table_keeps_every_nodes_view():
    frame = data_service.voting_frame(cluster_snapshot())

    assert sorted(frame["computed_by"]) == ["FOG-01", "FOG-02", "FOG-03"]
    assert set(frame["final_result"]) == {"confirmed"} and frame["provisional_result"].isna().all()
    assert list(data_service.origin_view(frame)["computed_by"]) == ["FOG-02"]


def test_health_and_collector_tables_report_what_nodes_expose():
    snapshot = cluster_snapshot(offline=("FOG-01",))

    health_rows = data_service.health_frame(snapshot).set_index("node")
    collectors = data_service.collector_frame(snapshot)

    assert health_rows.loc["FOG-01", "api"] == "unreachable" and health_rows.loc["FOG-01", "last_error"]
    assert health_rows.loc["FOG-02", "database"] == "ok" and health_rows.loc["FOG-02", "response_ms"] == 12.5
    assert "suricata: running" in health_rows.loc["FOG-02", "collectors"]
    assert set(collectors["node"]) == {"FOG-02", "FOG-03"} and set(collectors["collector"]) == {"suricata", "zeek"}


def test_last_successful_contact_is_remembered_across_refreshes():
    first = data_service.update_last_success({}, cluster_snapshot())
    later = data_service.update_last_success(first, cluster_snapshot(offline=("FOG-01",)))

    assert later["FOG-01"] == first["FOG-01"]  # kept from the previous refresh while offline
    cards = {c.node_id: c for c in data_service.node_cards(cluster_snapshot(offline=("FOG-01",)), later)}
    assert not cards["FOG-01"].online and cards["FOG-01"].last_success == NOW
    assert cards["FOG-02"].peer_view and cards["FOG-02"].response_ms == 12.5


# --- Figures --------------------------------------------------------------------------------


def test_votes_figure_stacks_the_three_decisions():
    figure = components.votes_figure(data_service.origin_view(data_service.voting_frame(cluster_snapshot())))

    assert [trace.name for trace in figure.data] == ["confirm", "reject", "abstain"]
    assert figure.layout.barmode == "stack"
    assert [list(trace.y) for trace in figure.data] == [[1], [0], [1]]


def test_figures_without_data_say_so():
    empty = data_service.voting_frame(cluster_snapshot(empty=True))

    for figure in (components.votes_figure(empty), components.round_status_figure({}),
                   components.response_time_figure(data_service.health_frame(cluster_snapshot(
                       offline=("FOG-01", "FOG-02", "FOG-03")))),
                   components.events_over_time_figure(data_service.events_frame([]))):
        assert figure.data == () and figure.layout.annotations


def test_round_status_figure_uses_known_order():
    figure = components.round_status_figure({"final": 2, "provisional": 1})

    assert list(figure.data[0].x) == ["provisional", "final"] and list(figure.data[0].y) == [1, 2]


# --- The Streamlit app --------------------------------------------------------------------


@pytest.fixture
def app(monkeypatch):
    """The real app script, with the network replaced by a synthetic snapshot."""
    state = {"snapshot": cluster_snapshot()}
    monkeypatch.setenv("FOGSHIELD_DASHBOARD_NODES", ",".join(f"{n.node_id}@{n.address}:{n.port}" for n in NODES))
    monkeypatch.setattr(FogShieldClient, "snapshot", lambda self, nodes=None: state["snapshot"])

    def events(self, nodes, event_filter):
        return [ok(n, "/events", EventList(node_id=n.node_id, events=[EventSummary(
            event_id=f"{i}" * 64, node_id=n.node_id, timestamp=NOW, source="suricata", event_type="suricata.flow",
            source_ip="198.51.100.9", protocol="tcp")])) for i, n in enumerate(nodes)]

    monkeypatch.setattr(FogShieldClient, "all_events", events)
    streamlit.cache_data.clear()
    streamlit.cache_resource.clear()

    def run(page: str = "Overview", snapshot: ClusterSnapshot | None = None) -> AppTest:
        if snapshot is not None:
            state["snapshot"] = snapshot
        streamlit.cache_data.clear()
        test = AppTest.from_file(APP, default_timeout=30)
        test.run()
        if page != "Overview":
            test.sidebar.radio[0].set_value(page).run()
        return test

    return run


def _texts(test: AppTest) -> str:
    parts = [e.value for e in (*test.markdown, *test.caption, *test.header, *test.subheader, *test.text)]
    parts += [e.label + " " + str(e.value) for e in test.metric]
    parts += [e.value for e in (*test.error, *test.warning, *test.info)]
    return "\n".join(map(str, parts))


@pytest.mark.parametrize("page", ["Overview", "Fog nodes", "Security events", "Security alerts",
                                  "Collaborative voting", "System health"])
def test_every_page_renders_with_all_nodes_online(app, page):
    test = app(page)

    assert not test.exception, test.exception
    assert not test.error  # in particular, no warning that the dashboard is exposed
    assert test.header[0].value == page


def test_overview_shows_the_real_counters(app):
    metrics = {m.label: m.value for m in app().metric}

    assert metrics["Configured nodes"] == "3" and metrics["Online nodes"] == "3" and metrics["Offline nodes"] == "0"
    assert metrics["Collected events"] == "27" and metrics["Received peer alerts"] == "6"
    assert metrics["Final: confirmed"] == "1"


@pytest.mark.parametrize("page", ["Overview", "Fog nodes", "Security alerts", "Collaborative voting",
                                  "System health"])
def test_pages_keep_working_when_nodes_are_offline(app, page):
    test = app(page, cluster_snapshot(offline=("FOG-01", "FOG-03")))

    assert not test.exception, test.exception
    if page == "Overview":
        metrics = {m.label: m.value for m in test.metric}
        assert (metrics["Online nodes"], metrics["Offline nodes"]) == ("1", "2")
        assert "no counters from FOG-01, FOG-03" in _texts(test)
    if page == "Fog nodes":
        assert "FOG-01  🔴 offline" in _texts(test) and "FOG-02  🟢 online" in _texts(test)


@pytest.mark.parametrize("page", ["Overview", "Security alerts", "Collaborative voting", "Security events"])
def test_pages_with_an_empty_history(app, page):
    test = app(page, cluster_snapshot(empty=True))

    assert not test.exception, test.exception


def test_events_page_rejects_an_invalid_ip_before_querying(app):
    test = app("Security events")
    test.text_input[2].set_value("not-an-ip")  # source IP
    test.button[0].click().run()  # Apply

    assert not test.exception and any("Invalid source IP" in e.value for e in test.error)


# --- End to end: three real nodes on loopback -------------------------------------------------


def _socket(ip: str) -> socket.socket:
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((ip, 0))
    return sock


async def test_dashboard_reads_three_real_nodes_and_survives_one_going_down(tmp_path, clean_env):
    ips = {"FOG-01": "127.0.0.51", "FOG-02": "127.0.0.52", "FOG-03": "127.0.0.53"}
    sockets = {n: _socket(ip) for n, ip in ips.items()}
    ports = {n: s.getsockname()[1] for n, s in sockets.items()}
    nodes = {}
    for node_id, ip in ips.items():
        base = tmp_path / node_id
        (base / "zeek").mkdir(parents=True)
        settings = Settings(
            node_id=node_id, node_name=node_id.lower(), node_ip=ip, api_port=ports[node_id],
            peer_nodes=",".join(f"{o}@{ips[o]}:{ports[o]}" for o in ips if o != node_id),
            database_path=base / "fog.db", checkpoint_path=base / "offsets.json",
            suricata_eve_path=base / "eve.json", zeek_log_path=base / "zeek", collector_start_position="beginning",
            collector_poll_interval=0.02, voting={"maintenance_interval_seconds": 0.02},
            communication={"health_check_interval_seconds": 0.1, "offline_retry_initial_seconds": 0.05,
                           "offline_retry_max_seconds": 0.1},
        )
        nodes[node_id] = FogNode(settings, sockets=[sockets[node_id]])
        await nodes[node_id].start()
    try:
        append(tmp_path / "FOG-01" / "eve.json", [suricata_alert(utc_now(), dst=ips["FOG-01"])])
        await eventually(lambda: _alerts(nodes["FOG-01"], 1))
        append(tmp_path / "FOG-02" / "eve.json", [suricata_alert(utc_now(), dst=ips["FOG-02"], n=2)])
        [alert] = await eventually(lambda: _alerts(nodes["FOG-02"], 1))
        await eventually(lambda: _final(nodes["FOG-02"], alert.alert_id))

        config = DashboardConfig(tuple(PeerNode.parse(f"{n}@{ips[n]}:{ports[n]}") for n in ips),
                                 source_address=ips["FOG-02"], timeout=2)  # reads as FOG-02
        with FogShieldClient(config) as client:
            snapshot = await asyncio.to_thread(client.snapshot)  # the nodes serve on this event loop
            events = await asyncio.to_thread(client.all_events, list(config.nodes),
                                             EventFilter(source="suricata", event_type="suricata.alert"))
            await nodes["FOG-03"].shutdown()
            degraded = await asyncio.to_thread(client.snapshot)
    finally:
        for node in nodes.values():
            await node.shutdown()

    metrics = data_service.overview(snapshot)
    assert (metrics.configured_nodes, metrics.online_nodes) == (3, 3)
    assert (metrics.events, metrics.alerts) == (2, 2) and metrics.peer_alerts == 4
    alerts = data_service.alerts_frame(snapshot).set_index("alert_id")
    assert alerts.loc[alert.alert_id, "collaborative_status"] == "final: confirmed"  # FOG-01 corroborated
    assert sorted(data_service.events_frame(events)["node"]) == ["FOG-01", "FOG-02"]
    after = data_service.overview(degraded)
    assert (after.online_nodes, after.offline_nodes, after.reporting_nodes) == (2, ["FOG-03"], ["FOG-01", "FOG-02"])


async def _alerts(node: FogNode, count: int):
    from fog_agent.storage import AlertRepository

    found = await AlertRepository(node.database).query()
    return found if len(found) == count else None


async def _final(node: FogNode, alert_id: str):
    result = await node.voting.alert_result(alert_id)
    return result if result is not None and result.status.value == "final" else None


def test_no_secret_or_public_binding_in_the_streamlit_configuration():
    config = (REPO / ".streamlit" / "config.toml").read_text()

    assert 'address = "127.0.0.1"' in config and "gatherUsageStats = false" in config
    assert not any(word in config.lower() for word in ("password", "token", "secret", "0.0.0.0"))


def test_the_agent_never_imports_the_dashboard():
    sources = [p for p in (REPO / "fog_agent").rglob("*.py") if "dashboard" not in p.parts]

    assert not [str(p) for p in sources if "fog_agent.dashboard" in p.read_text() or "streamlit" in p.read_text()]
