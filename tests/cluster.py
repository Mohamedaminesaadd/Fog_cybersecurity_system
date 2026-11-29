"""In-process FogShield clusters for tests: synthetic logs, nodes on a fake network, a manual clock.

Each node is a real :class:`FogNode` (collectors, storage, detection, voting,
API) whose peer traffic goes through :class:`tests.fakes.FakeNetwork`, so a
link can be cut in one or both directions. All data is synthetic (RFC 5737
documentation addresses).
"""

from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timedelta
from pathlib import Path

from fog_agent.config import Settings
from fog_agent.models.common import utc_now
from fog_agent.node import FogNode
from fog_agent.storage import AlertRepository
from tests.fakes import FakeNetwork

ATTACKER = "198.51.100.77"
IPS = {"FOG-01": "10.8.0.1", "FOG-02": "10.8.0.3", "FOG-03": "10.8.0.4"}
ALL = tuple(IPS)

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
    def __init__(self, tmp_path: Path, clock=None) -> None:
        self.tmp_path = tmp_path
        self.clock = clock or utc_now
        self.apps: dict[str, object] = {}
        self.nodes: dict[str, FogNode] = {}
        self.networks: dict[str, FakeNetwork] = {}

    def __getitem__(self, node_id: str) -> FogNode:
        return self.nodes[node_id]

    async def start(self, node_id: str, members=ALL, **overrides) -> FogNode:
        network = self.networks.setdefault(node_id, FakeNetwork(IPS[node_id], self.apps))
        node = FogNode(node_settings(self.tmp_path, node_id, members, **overrides), serve_api=False,
                       peer_transport=network, clock=self.clock)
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

    def cut(self, side_a, side_b) -> None:
        """Partition: no traffic between any node of ``side_a`` and any node of ``side_b``."""
        for a in side_a:
            for b in side_b:
                self.networks[a].down.add(IPS[b])
                self.networks[b].down.add(IPS[a])

    def heal(self) -> None:
        for network in self.networks.values():
            network.down.clear()

    def eve(self, node_id: str) -> Path:
        return self.tmp_path / node_id / "eve.json"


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


async def true_(value):
    """Wrap a plain value for :func:`eventually`."""
    return value


class ManualClock:
    """Wall clock shared by a cluster's nodes, moved forward by the test."""

    def __init__(self, now: datetime | None = None) -> None:
        self.now = now or utc_now()

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)
