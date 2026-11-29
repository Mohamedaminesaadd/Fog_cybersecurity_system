"""Read-only HTTP client the dashboard uses to query each fog node directly.

The dashboard is a monitoring client, not a part of the system: it sends
``GET`` requests only, to each node's own API, and never forwards, decides or
votes anything. Every node is queried independently and in parallel, so an
unreachable or slow node only affects its own results (bounded by the
timeout), never the others'.

Nodes identify callers by WireGuard source address, so the dashboard reads
with the identity of the fog node it runs on (it must run on one, and its
requests must leave from that node's WireGuard address).
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Generic, TypeVar

import httpx
from pydantic import TypeAdapter, ValidationError

from fog_agent import __version__
from fog_agent.communication.schemas import AlertList, EventList, HealthReport, StatusReport
from fog_agent.config.settings import ensure_private_address, load_settings
from fog_agent.models.common import utc_now
from fog_agent.models.node import NodeInfo, PeerNode
from fog_agent.models.votes import RoundResult

T = TypeVar("T")

#: The three fog nodes of the deployment (docs/deployment.md). Override with FOGSHIELD_DASHBOARD_NODES.
DEFAULT_NODES = "FOG-01@10.8.0.1:8800,FOG-02@10.8.0.3:8800,FOG-03@10.8.0.4:8800"
DEFAULT_TIMEOUT = 3.0
DEFAULT_REFRESH_SECONDS = 15
MAX_LIMIT = 1000


@dataclass(frozen=True, slots=True)
class DashboardConfig:
    """Which nodes to query and how. Built from environment variables by :meth:`from_env`."""

    nodes: tuple[PeerNode, ...]
    #: Local address requests leave from (this node's WireGuard address); ``None``: chosen by the system.
    source_address: str | None = None
    timeout: float = DEFAULT_TIMEOUT
    refresh_seconds: int = DEFAULT_REFRESH_SECONDS

    def __post_init__(self) -> None:
        if not self.nodes:
            raise ValueError("no fog node to monitor")
        if len({node.node_id for node in self.nodes}) != len(self.nodes):
            raise ValueError("a node is listed more than once")
        for node in self.nodes:
            # The dashboard never talks to public addresses either (plain HTTP inside WireGuard).
            ensure_private_address(node.address, f"node {node.node_id} address")
        if not 0 < self.timeout <= 30:
            raise ValueError("timeout must be between 0 and 30 seconds")
        if not 1 <= self.refresh_seconds <= 3600:
            raise ValueError("refresh_seconds must be between 1 and 3600")

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> DashboardConfig:
        """Configuration from ``FOGSHIELD_DASHBOARD_*`` variables.

        ``FOGSHIELD_DASHBOARD_ENV_FILE``: a node configuration (e.g.
        ``/etc/fogshield/fogshield.env``); the dashboard then monitors that
        node and its peers, from that node's address. Otherwise
        ``FOGSHIELD_DASHBOARD_NODES`` (``ID@IP:PORT,...``, default: the three
        deployed nodes) and the optional ``FOGSHIELD_DASHBOARD_SOURCE_ADDRESS``.
        ``FOGSHIELD_DASHBOARD_TIMEOUT`` (seconds) and
        ``FOGSHIELD_DASHBOARD_REFRESH_SECONDS`` tune the requests.
        """
        env = os.environ if environ is None else environ
        timeout = float(env.get("FOGSHIELD_DASHBOARD_TIMEOUT") or DEFAULT_TIMEOUT)
        refresh = int(env.get("FOGSHIELD_DASHBOARD_REFRESH_SECONDS") or DEFAULT_REFRESH_SECONDS)
        env_file = env.get("FOGSHIELD_DASHBOARD_ENV_FILE")
        if env_file:
            settings = load_settings(Path(env_file))
            own = PeerNode(node_id=settings.node_id, address=settings.node_ip, port=settings.api_port)
            nodes = tuple(sorted([own, *settings.peer_nodes], key=lambda node: node.node_id))
            return cls(nodes, source_address=settings.bind_host, timeout=timeout, refresh_seconds=refresh)
        spec = env.get("FOGSHIELD_DASHBOARD_NODES") or DEFAULT_NODES
        nodes = tuple(PeerNode.parse(item) for item in spec.split(",") if item.strip())
        return cls(nodes, source_address=env.get("FOGSHIELD_DASHBOARD_SOURCE_ADDRESS") or None, timeout=timeout,
                   refresh_seconds=refresh)


@dataclass(frozen=True, slots=True)
class ApiResult(Generic[T]):
    """Outcome of one request to one node: the validated answer, or why there is none."""

    node_id: str
    path: str
    data: T | None = None
    error: str | None = None
    status_code: int | None = None
    #: Measured by the dashboard (request sent to answer received), in milliseconds.
    latency_ms: float | None = None
    fetched_at: datetime = field(default_factory=utc_now)

    @property
    def ok(self) -> bool:
        return self.error is None and self.data is not None


@dataclass(frozen=True, slots=True)
class EventFilter:
    """Filters sent to ``GET /events`` (applied by each node)."""

    source: str | None = None
    event_type: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    protocol: str | None = None
    since: datetime | None = None
    until: datetime | None = None
    limit: int = 200

    def params(self) -> dict[str, str | int]:
        params: dict[str, str | int] = {"limit": max(1, min(self.limit, MAX_LIMIT))}
        for name in ("source", "event_type", "source_ip", "destination_ip", "protocol"):
            value = getattr(self, name)
            if value:
                params[name] = value
        for name in ("since", "until"):
            value = getattr(self, name)
            if value is not None:
                params[name] = value.isoformat()
        return params


@dataclass(frozen=True, slots=True)
class NodeSnapshot:
    """Everything the dashboard fetched from one node in one refresh."""

    node: PeerNode
    health: ApiResult[HealthReport]
    peers: ApiResult[list[NodeInfo]]
    status: ApiResult[StatusReport]
    alerts: ApiResult[AlertList]
    rounds: ApiResult[list[RoundResult]]

    @property
    def online(self) -> bool:
        return self.health.ok


@dataclass(frozen=True, slots=True)
class ClusterSnapshot:
    nodes: tuple[NodeSnapshot, ...]
    taken_at: datetime


_ADAPTERS: dict[Any, TypeAdapter[Any]] = {}


def _adapter(model: Any) -> TypeAdapter[Any]:
    if model not in _ADAPTERS:
        _ADAPTERS[model] = TypeAdapter(model)
    return _ADAPTERS[model]


class FogShieldClient:
    """Queries fog nodes' APIs (GET only). Thread-safe; one instance per dashboard process."""

    def __init__(self, config: DashboardConfig, *, transport: httpx.BaseTransport | None = None,
                 clock: Callable[[], datetime] = utc_now) -> None:
        self.config = config
        self._clock = clock
        self._http = httpx.Client(
            transport=transport or httpx.HTTPTransport(local_address=config.source_address, retries=0),
            timeout=httpx.Timeout(config.timeout),
            headers={"User-Agent": f"FogShield-dashboard/{__version__}"},
            follow_redirects=False,
            trust_env=False,  # never through an HTTP proxy outside the tunnel
        )

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> FogShieldClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # One endpoint --------------------------------------------------------------

    def get(self, node: PeerNode, path: str, model: Any, params: Mapping[str, Any] | None = None) -> ApiResult[Any]:
        started = time.perf_counter()
        try:
            response = self._http.get(node.base_url + path, params=params)
        except httpx.TimeoutException:
            return ApiResult(node.node_id, path, error="timeout", fetched_at=self._clock())
        except httpx.HTTPError as exc:
            return ApiResult(node.node_id, path, error=f"unreachable: {type(exc).__name__}", fetched_at=self._clock())
        latency = round((time.perf_counter() - started) * 1000, 1)
        common = {"status_code": response.status_code, "latency_ms": latency, "fetched_at": self._clock()}
        if response.status_code != 200:
            return ApiResult(node.node_id, path, error=_describe_status(response), **common)
        try:
            data = _adapter(model).validate_json(response.content)
        except ValidationError as exc:
            return ApiResult(node.node_id, path, error=f"invalid response ({exc.error_count()} errors)", **common)
        return ApiResult(node.node_id, path, data=data, **common)

    def health(self, node: PeerNode) -> ApiResult[HealthReport]:
        return self.get(node, "/health", HealthReport)

    def peers(self, node: PeerNode) -> ApiResult[list[NodeInfo]]:
        return self.get(node, "/nodes", list[NodeInfo])

    def status(self, node: PeerNode) -> ApiResult[StatusReport]:
        return self.get(node, "/status", StatusReport)

    def alerts(self, node: PeerNode, *, scope: str = "local", limit: int = 500) -> ApiResult[AlertList]:
        return self.get(node, "/alerts", AlertList, {"scope": scope, "limit": max(1, min(limit, MAX_LIMIT))})

    def rounds(self, node: PeerNode, *, limit: int = 500) -> ApiResult[list[RoundResult]]:
        return self.get(node, "/rounds", list[RoundResult], {"limit": max(1, min(limit, MAX_LIMIT))})

    def events(self, node: PeerNode, event_filter: EventFilter | None = None) -> ApiResult[EventList]:
        return self.get(node, "/events", EventList, (event_filter or EventFilter()).params())

    # Every node ----------------------------------------------------------------

    def snapshot(self, nodes: Sequence[PeerNode] | None = None) -> ClusterSnapshot:
        """Health, peers, status, own alerts and rounds of every node, queried in parallel."""
        nodes = tuple(nodes or self.config.nodes)
        calls = [self.health, self.peers, self.status, self.alerts, self.rounds]
        with ThreadPoolExecutor(max_workers=max(1, len(nodes) * len(calls))) as pool:
            futures = {(node.node_id, call.__name__): pool.submit(call, node) for node in nodes for call in calls}
            results = {key: future.result() for key, future in futures.items()}
        return ClusterSnapshot(
            nodes=tuple(NodeSnapshot(node, *(results[(node.node_id, call.__name__)] for call in calls))
                        for node in nodes),
            taken_at=self._clock(),
        )

    def all_events(self, nodes: Sequence[PeerNode], event_filter: EventFilter) -> list[ApiResult[EventList]]:
        """``GET /events`` on each of ``nodes``, in parallel; each node answers for itself."""
        with ThreadPoolExecutor(max_workers=max(1, len(nodes))) as pool:
            return list(pool.map(lambda node: self.events(node, event_filter), nodes))


def _describe_status(response: httpx.Response) -> str:
    detail = ""
    try:
        body = response.json()
    except ValueError:
        body = None
    if isinstance(body, dict) and isinstance(body.get("detail"), str):
        detail = f": {body['detail'][:120]}"
    hint = {403: " (this machine is not a fog node known to that node)",
            404: " (endpoint not available on that node)"}.get(response.status_code, "")
    return f"HTTP {response.status_code}{detail}{hint}"
