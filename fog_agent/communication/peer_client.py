"""Outbound communication with peer nodes, and the peers' availability status.

There is no central server: every node sends its own alerts, the voting
rounds it opens and its own votes directly to each configured peer. No peer
is assumed to be online.

Delivery
--------
Each message is POSTed to every peer concurrently. Per peer:

1. Up to ``max_attempts`` tries. Timeouts, connection errors, HTTP 5xx and 429
   are retried after a bounded exponential backoff with jitter
   (``backoff_initial_seconds`` doubled per retry, capped at
   ``backoff_max_seconds``, times a random factor in [0.5, 1]).
2. A 2xx answer is final: ``inserted``/``updated`` count as delivered,
   ``duplicate``/``stale`` mean the peer already had it (or a version that
   supersedes it); re-deliveries are safe.
3. Other 4xx answers are final and not retried: ``409`` means the peer holds
   a different version or the voting round has closed (``CONFLICT``);
   anything else is ``REJECTED``. Both are logged.
4. If every attempt fails, the peer is marked offline and the message goes to
   a bounded per-peer **outbox**, retried by :meth:`PeerClient.flush_outbox`.

An offline peer is not contacted again until its retry time, which doubles
after each failure (``offline_retry_initial_seconds`` up to
``offline_retry_max_seconds``). Messages for it are queued without waiting
for timeouts, so a dead peer never slows the node down.

The outbox is in memory: it survives peer outages, not agent restarts.
``GET /alerts`` lets a peer catch up on what it missed.

Network
-------
Requests leave from ``NODE_IP`` (``local_address``), so they go through the
WireGuard tunnel and peers can identify the sender by address. HTTP proxy
environment variables are ignored (``trust_env=False``), so traffic meant for
peers can never be diverted outside the tunnel. Redirects are not followed.
"""

from __future__ import annotations

import asyncio
import logging
import random
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Self

import httpx
from pydantic import ValidationError

from fog_agent import __version__
from fog_agent.communication.schemas import NODE_HEADER, AlertList, CommunicationConfig, HealthReport
from fog_agent.models.alerts import Alert
from fog_agent.models.common import utc_now
from fog_agent.models.node import NodeInfo, NodeStatus, PeerNode
from fog_agent.models.votes import Vote, VotingRound

if TYPE_CHECKING:
    from fog_agent.config.settings import Settings

logger = logging.getLogger(__name__)


# --- Peer availability --------------------------------------------------------------


@dataclass(slots=True)
class PeerState:
    peer: PeerNode
    status: NodeStatus = NodeStatus.UNKNOWN
    node_name: str | None = None
    last_seen: datetime | None = None
    last_error: str | None = None
    consecutive_failures: int = 0
    #: Monotonic time before which an offline peer is not contacted again.
    retry_at: float = 0.0


class PeerRegistry:
    """What this node currently knows about each peer's reachability."""

    def __init__(
        self,
        peers: Iterable[PeerNode],
        *,
        offline_retry_initial: float = 5.0,
        offline_retry_max: float = 300.0,
        clock: Callable[[], datetime] = utc_now,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._states = {peer.node_id: PeerState(peer) for peer in peers}
        self._initial = offline_retry_initial
        self._max = offline_retry_max
        self._clock = clock
        self._monotonic = monotonic

    @classmethod
    def from_settings(cls, settings: Settings, **kwargs: Any) -> PeerRegistry:
        config = settings.communication
        return cls(
            settings.peer_nodes,
            offline_retry_initial=config.offline_retry_initial_seconds,
            offline_retry_max=config.offline_retry_max_seconds,
            **kwargs,
        )

    def states(self) -> list[PeerState]:
        return list(self._states.values())

    def get(self, node_id: str) -> PeerState:
        return self._states[node_id]

    def __contains__(self, node_id: object) -> bool:
        return node_id in self._states

    @property
    def online_count(self) -> int:
        return sum(state.status is NodeStatus.ONLINE for state in self._states.values())

    def is_due(self, node_id: str) -> bool:
        """False while an offline peer is waiting out its retry delay."""
        state = self._states[node_id]
        return state.status is not NodeStatus.OFFLINE or self._monotonic() >= state.retry_at

    def mark_success(self, node_id: str, *, node_name: str | None = None) -> None:
        state = self._states[node_id]
        if state.status is NodeStatus.OFFLINE:
            logger.info(
                "peer reachable again",
                extra={"event": "peer.online", "peer": node_id, "after_failures": state.consecutive_failures},
            )
        state.status = NodeStatus.ONLINE
        state.last_seen = self._clock()
        state.last_error = None
        state.consecutive_failures = 0
        state.retry_at = 0.0
        if node_name is not None:
            state.node_name = node_name[:64]

    def mark_failure(self, node_id: str, error: str) -> None:
        state = self._states[node_id]
        state.consecutive_failures += 1
        delay = min(self._initial * 2 ** (state.consecutive_failures - 1), self._max)
        state.retry_at = self._monotonic() + delay
        state.last_error = error[:500]
        if state.status is not NodeStatus.OFFLINE:
            logger.warning(
                "peer unreachable",
                extra={"event": "peer.offline", "peer": node_id, "error": state.last_error, "retry_in_seconds": delay},
            )
        state.status = NodeStatus.OFFLINE

    def node_info(self, state: PeerState) -> NodeInfo:
        return NodeInfo(
            node_id=state.peer.node_id,
            address=state.peer.address,
            port=state.peer.port,
            is_self=False,
            status=state.status,
            node_name=state.node_name,
            last_seen=state.last_seen,
            last_error=state.last_error,
        )


# --- Delivery -----------------------------------------------------------------------


class DeliveryStatus(StrEnum):
    #: Stored by the peer.
    DELIVERED = "delivered"
    #: The peer already had this message (or, for a round, one that supersedes it).
    DUPLICATE = "duplicate"
    #: The peer refused it (HTTP 4xx); not retried.
    REJECTED = "rejected"
    #: The peer holds a different version of it, or the round has closed (HTTP 409); not retried.
    CONFLICT = "conflict"
    #: The peer is unreachable; kept in the outbox for a later retry.
    QUEUED = "queued"
    #: The peer is unreachable and the outbox is disabled.
    UNDELIVERED = "undelivered"


@dataclass(frozen=True, slots=True)
class Delivery:
    node_id: str
    status: DeliveryStatus
    attempts: int
    detail: str = ""


@dataclass(frozen=True, slots=True)
class _Message:
    path: str
    #: Identity in the outbox: queuing the same message twice keeps one copy.
    key: tuple[str, ...]
    payload: dict[str, Any]
    description: str = field(default="", compare=False)


class PeerUnavailableError(Exception):
    """A peer could not be reached or gave an unusable answer."""


class PeerClient:
    """Sends this node's alerts, voting rounds and votes to its peers and probes their health."""

    def __init__(
        self,
        node_id: str,
        registry: PeerRegistry,
        config: CommunicationConfig | None = None,
        *,
        timeout: float = 3.0,
        local_address: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: random.Random | None = None,
    ) -> None:
        self.node_id = node_id
        self.registry = registry
        self.config = config if config is not None else CommunicationConfig()
        self.local_address = local_address
        self._sleep = sleep
        self._rng = rng if rng is not None else random.Random()
        self._http = httpx.AsyncClient(
            transport=transport or httpx.AsyncHTTPTransport(local_address=local_address, retries=0),
            timeout=httpx.Timeout(timeout),
            headers={NODE_HEADER: node_id, "User-Agent": f"FogShield/{__version__}"},
            follow_redirects=False,
            trust_env=False,
        )
        self._outbox: dict[str, OrderedDict[tuple[str, ...], _Message]] = {
            state.peer.node_id: OrderedDict() for state in registry.states()
        }

    @classmethod
    def from_settings(cls, settings: Settings, registry: PeerRegistry, **kwargs: Any) -> Self:
        return cls(
            settings.node_id,
            registry,
            settings.communication,
            timeout=settings.peer_timeout_seconds,
            local_address=settings.bind_host,
            **kwargs,
        )

    async def aclose(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    @property
    def trust_env(self) -> bool:
        return self._http.trust_env

    def outbox_sizes(self) -> dict[str, int]:
        return {node_id: len(queue) for node_id, queue in self._outbox.items()}

    # Sending ------------------------------------------------------------------

    async def broadcast_alert(self, alert: Alert) -> dict[str, Delivery]:
        """Send one of this node's alerts to every peer."""
        if alert.origin_node_id != self.node_id:
            raise ValueError("only this node's own alerts are broadcast; peers send their own")
        message = _Message("/alerts", ("alert", alert.alert_id), alert.model_dump(mode="json"),
                           description=f"alert {alert.alert_id}")
        return await self._broadcast(message)

    async def broadcast_round(self, round_: VotingRound) -> dict[str, Delivery]:
        """Announce a voting round this node opened to every peer."""
        if round_.initiator_node_id != self.node_id:
            raise ValueError("a node only announces the voting rounds it opened")
        message = _Message("/rounds", ("round", round_.round_id), round_.model_dump(mode="json"),
                           description=f"round {round_.round} on {round_.alert_id}")
        return await self._broadcast(message)

    async def broadcast_vote(self, vote: Vote) -> dict[str, Delivery]:
        """Send this node's vote to every peer."""
        if vote.voter_node_id != self.node_id:
            raise ValueError("a node only sends its own votes")
        message = _Message("/votes", ("vote", vote.vote_id), vote.model_dump(mode="json"),
                           description=f"vote in round {vote.round} on {vote.alert_id}")
        return await self._broadcast(message)

    async def flush_outbox(self) -> dict[str, int]:
        """Retry queued messages for every peer whose retry time has come. Returns counts sent."""
        due = [s.peer for s in self.registry.states() if self._outbox[s.peer.node_id] and self.registry.is_due(s.peer.node_id)]
        counts = await asyncio.gather(*(self._flush_peer(peer) for peer in due))
        return dict(zip((peer.node_id for peer in due), counts, strict=True))

    async def _broadcast(self, message: _Message) -> dict[str, Delivery]:
        peers = [state.peer for state in self.registry.states()]
        deliveries = await asyncio.gather(*(self._deliver(peer, message) for peer in peers))
        return {delivery.node_id: delivery for delivery in deliveries}

    async def _deliver(self, peer: PeerNode, message: _Message) -> Delivery:
        if not self.registry.is_due(peer.node_id):
            return self._enqueue(peer.node_id, message, 0, "peer offline; will retry later")
        response, attempts, error = await self._request("POST", peer, message.path, json=message.payload)
        if response is None:
            self.registry.mark_failure(peer.node_id, error)
            return self._enqueue(peer.node_id, message, attempts, error)
        self.registry.mark_success(peer.node_id)
        return self._interpret(peer.node_id, message, response, attempts)

    async def _flush_peer(self, peer: PeerNode) -> int:
        queue = self._outbox[peer.node_id]
        sent = 0
        for key, message in list(queue.items()):
            response, attempts, error = await self._request("POST", peer, message.path, json=message.payload)
            if response is None:
                self.registry.mark_failure(peer.node_id, error)
                break  # still down: keep the rest queued, in order
            self.registry.mark_success(peer.node_id)
            self._interpret(peer.node_id, message, response, attempts)
            queue.pop(key, None)
            sent += 1
        if sent:
            logger.info(
                "delivered queued messages",
                extra={"event": "peer.outbox_flushed", "peer": peer.node_id, "sent": sent, "remaining": len(queue)},
            )
        return sent

    def _enqueue(self, node_id: str, message: _Message, attempts: int, detail: str) -> Delivery:
        if self.config.outbox_size == 0:
            return Delivery(node_id, DeliveryStatus.UNDELIVERED, attempts, detail)
        queue = self._outbox[node_id]
        queue[message.key] = message
        queue.move_to_end(message.key)
        while len(queue) > self.config.outbox_size:
            _, dropped = queue.popitem(last=False)
            logger.warning(
                "outbox full; dropping the oldest queued message",
                extra={"event": "peer.outbox_overflow", "peer": node_id, "dropped": dropped.description},
            )
        return Delivery(node_id, DeliveryStatus.QUEUED, attempts, detail)

    def _interpret(self, node_id: str, message: _Message, response: httpx.Response, attempts: int) -> Delivery:
        code = response.status_code
        if code in (200, 201):
            status = _json_field(response, "status")
            outcome = DeliveryStatus.DUPLICATE if status in ("duplicate", "stale") else DeliveryStatus.DELIVERED
            return Delivery(node_id, outcome, attempts, str(status))
        detail = f"HTTP {code}: {_json_field(response, 'detail')}"[:300]
        outcome = DeliveryStatus.CONFLICT if code == 409 else DeliveryStatus.REJECTED
        logger.warning(
            "peer refused message",
            extra={"event": f"peer.{outcome.value}", "peer": node_id, "subject": message.description, "detail": detail},
        )
        return Delivery(node_id, outcome, attempts, detail)

    # Probing and pulling ------------------------------------------------------

    async def check_peers(self) -> dict[str, NodeStatus]:
        """Probe ``GET /health`` of every peer that is due, and update their status."""
        due = [s.peer for s in self.registry.states() if self.registry.is_due(s.peer.node_id)]
        await asyncio.gather(*(self._probe(peer) for peer in due))
        return {state.peer.node_id: state.status for state in self.registry.states()}

    async def _probe(self, peer: PeerNode) -> None:
        try:
            response = await self._http.get(peer.base_url + "/health")
        except httpx.HTTPError as exc:
            self.registry.mark_failure(peer.node_id, _describe(exc))
            return
        if response.status_code != 200:
            self.registry.mark_failure(peer.node_id, f"health check answered HTTP {response.status_code}")
            return
        try:
            report = HealthReport.model_validate_json(response.content)
        except ValidationError:
            self.registry.mark_failure(peer.node_id, "health check returned an invalid answer")
            return
        if report.node_id != peer.node_id:
            self.registry.mark_failure(
                peer.node_id, f"{peer.base_url} answers as {report.node_id!r}, expected {peer.node_id!r}"
            )
            return
        self.registry.mark_success(peer.node_id, node_name=report.node_name)

    async def fetch_alerts(self, node_id: str, *, since: datetime | None = None, limit: int = 100) -> list[Alert]:
        """Pull a peer's own alerts (``GET /alerts``), e.g. to catch up after an outage."""
        peer = self.registry.get(node_id).peer
        params: dict[str, str | int] = {"scope": "local", "limit": limit}
        if since is not None:
            params["since"] = since.isoformat()
        response, _, error = await self._request("GET", peer, "/alerts", params=params)
        if response is None:
            self.registry.mark_failure(node_id, error)
            raise PeerUnavailableError(f"{node_id}: {error}")
        self.registry.mark_success(node_id)
        if response.status_code != 200:
            raise PeerUnavailableError(f"{node_id}: GET /alerts answered HTTP {response.status_code}")
        try:
            listing = AlertList.model_validate_json(response.content)
        except ValidationError as exc:
            raise PeerUnavailableError(f"{node_id}: invalid alert list: {exc.error_count()} errors") from None
        alerts = []
        for record in listing.alerts:
            if record.alert.origin_node_id != node_id:  # a peer only vouches for its own alerts
                logger.warning(
                    "ignoring alert a peer listed on behalf of another node",
                    extra={"event": "peer.foreign_alert", "peer": node_id, "alert_id": record.alert.alert_id},
                )
                continue
            alerts.append(record.alert)
        return alerts

    # HTTP with retries --------------------------------------------------------

    async def _request(
        self, method: str, peer: PeerNode, path: str, **kwargs: Any
    ) -> tuple[httpx.Response | None, int, str]:
        """Send with bounded retries. Returns (response or None, attempts, last error)."""
        error = ""
        attempts = self.config.max_attempts
        for attempt in range(1, attempts + 1):
            try:
                response = await self._http.request(method, peer.base_url + path, **kwargs)
            except httpx.HTTPError as exc:
                error = _describe(exc)
            else:
                if response.status_code < 500 and response.status_code != 429:
                    return response, attempt, ""
                error = f"HTTP {response.status_code}"
            if attempt < attempts:
                delay = self._backoff(attempt)
                logger.debug(
                    "retrying peer request",
                    extra={"event": "peer.retry", "peer": peer.node_id, "path": path, "attempt": attempt,
                           "error": error, "delay_seconds": round(delay, 3)},
                )
                await self._sleep(delay)
        return None, attempts, error

    def _backoff(self, attempt: int) -> float:
        base = min(self.config.backoff_initial_seconds * 2 ** (attempt - 1), self.config.backoff_max_seconds)
        return base * self._rng.uniform(0.5, 1.0)


def _describe(exc: httpx.HTTPError) -> str:
    kind = "timeout" if isinstance(exc, httpx.TimeoutException) else "connection failed"
    message = str(exc) or type(exc).__name__
    return f"{kind}: {message}"[:300]


def _json_field(response: httpx.Response, name: str) -> object:
    try:
        body = response.json()
    except ValueError:
        return None
    return body.get(name) if isinstance(body, dict) else None
