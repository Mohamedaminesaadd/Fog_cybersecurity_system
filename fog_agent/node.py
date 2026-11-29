"""Lifecycle of one fog node. Every node runs this same code with its own configuration.

There is no central orchestrator: a :class:`FogNode` only orchestrates itself,
and keeps working on its own when some or all of its peers are offline.

::

    Suricata collector ─┐
                        ├─► normalise ─► store events ─► detect ─► store alerts ─► publish queue
    Zeek collector ─────┘                                                              │
                                    peers ◄── alert, then a voting round on it ◄───────┘

    API (FastAPI on NODE_IP): health, status, peer alerts, voting rounds, votes
    background: peer health checks and outbox retries, voting maintenance

Each part runs as its own asyncio task under a supervisor: a part that fails
unexpectedly is logged and restarted after a growing delay (1 s up to 60 s),
without stopping the others. Only the API server is critical: if it stops,
the node shuts down so that the service manager can restart it.

Data guarantees
---------------
* **At-least-once collection.** Collector offsets are committed only after a
  batch's events (and the alerts they raised) are stored. A batch interrupted
  by a crash or a shutdown is read again after the restart; storage drops the
  replayed events as duplicates, and only *new* events go to detection, so an
  event is never counted twice.
* **Storage failures** (disk full, locked database) are retried with a
  growing delay (0.5 s up to 30 s) without reading further, and reported by
  ``GET /health``.
* **Peers never slow detection down.** New alerts go to a bounded queue
  served by a separate task; peer timeouts, retries and the outbox are the
  peer client's business. Alerts that were stored but never put to a vote
  (the node stopped first) are published at the next start.

Shutdown (:meth:`FogNode.shutdown`), within ``SHUTDOWN_TIMEOUT_SECONDS``:
collectors finish the batch in progress, queued alerts get a chance to go
out, the API stops accepting requests, background tasks are cancelled, then
collector offsets are saved and the database is closed.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import logging
import socket
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import httpx
import uvicorn

from fog_agent import __version__
from fog_agent.collectors import BaseCollector, JsonFileCheckpointStore, SourceRecord, SuricataCollector, ZeekCollector
from fog_agent.communication import NodeContext, PeerClient, PeerRegistry, create_app, server_config
from fog_agent.communication.schemas import ComponentStatus, StatusReport
from fog_agent.config.settings import Settings
from fog_agent.detection import LocalDetector
from fog_agent.models.alerts import Alert
from fog_agent.models.common import utc_now
from fog_agent.normalization import EventNormalizer
from fog_agent.storage import (
    AlertRepository,
    Database,
    EventRepository,
    PeerAlertRepository,
    StorageError,
    StoreResult,
)
from fog_agent.voting import VotingEngine, VotingError

logger = logging.getLogger(__name__)

#: Local alerts waiting to be sent to the peers; beyond this, new ones wait for the next start.
PUBLISH_QUEUE_SIZE = 1000
#: At startup, own alerts this recent that were never put to a vote are published.
PUBLISH_BACKLOG_SECONDS = 3600.0
STORAGE_RETRY_INITIAL_SECONDS = 0.5
STORAGE_RETRY_MAX_SECONDS = 30.0
RESTART_DELAY_INITIAL_SECONDS = 1.0
RESTART_DELAY_MAX_SECONDS = 60.0


class NodeError(Exception):
    """The node had to stop (for example, its API server stopped unexpectedly)."""


async def monitor_peers(client: PeerClient, interval: float) -> None:
    """Probe peers and flush the outbox every ``interval`` seconds, forever."""
    while True:
        try:
            await client.check_peers()
            await client.flush_outbox()
        except Exception:  # noqa: BLE001 - monitoring must never stop the node
            logger.exception("peer monitoring round failed", extra={"event": "node.monitor_error"})
        await asyncio.sleep(interval)


def bind_api_socket(settings: Settings) -> socket.socket:
    """Bind the API socket to NODE_IP (never a wildcard). Raises ``OSError`` with a clear message."""
    host, port = settings.bind_host, settings.api_port
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((host, port))
    except OSError as exc:
        sock.close()
        raise OSError(
            exc.errno, f"cannot listen on {host}:{port}: {exc.strerror} "
            "(is the WireGuard interface up with NODE_IP assigned, and the port free?)"
        ) from exc
    return sock


class _Server(uvicorn.Server):
    """uvicorn server that leaves SIGINT/SIGTERM to the node.

    uvicorn's own handling re-raises the signal once *it* has stopped, which
    for SIGTERM kills the process before the node has saved its offsets and
    closed its database.
    """

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


@dataclass
class PipelineCounters:
    """What the pipeline has done since the node started."""

    batches: int = 0
    records: int = 0
    events_rejected: int = 0
    events_stored: int = 0
    events_duplicate: int = 0
    alerts_raised: int = 0
    alerts_published: int = 0
    #: Alerts not queued for publication because the queue was full (they stay stored).
    alerts_not_queued: int = 0
    storage_failures: int = 0


@dataclass
class _Component:
    name: str
    critical: bool = False
    state: str = "running"
    restarts: int = 0
    last_error: str | None = None
    task: asyncio.Task[None] | None = field(default=None, repr=False)

    def status(self) -> ComponentStatus:
        return ComponentStatus(name=self.name, state=self.state, restarts=self.restarts,  # type: ignore[arg-type]
                               last_error=self.last_error)


class FogNode:
    """One fog node: its pipeline, its API and its background work."""

    def __init__(
        self,
        settings: Settings,
        *,
        sockets: list[socket.socket] | None = None,
        serve_api: bool = True,
        peer_transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.settings = settings
        self.counters = PipelineCounters()
        self._sockets = sockets
        self._serve_api = serve_api
        self._peer_transport = peer_transport
        self._clock = clock
        self._components: dict[str, _Component] = {}
        self._publish_queue: asyncio.Queue[Alert] = asyncio.Queue(PUBLISH_QUEUE_SIZE)
        self._stopping = asyncio.Event()
        self._critical_stop = asyncio.Event()
        self._storage_error: str | None = None
        #: Alert the publisher is sending right now, if any.
        self._publishing: Alert | None = None
        self._started = False
        self._shut_down = False
        # Set by start().
        self.database: Database | None = None
        self.collectors: list[BaseCollector] = []
        self.peer_client: PeerClient | None = None
        self._server: _Server | None = None

    # Lifecycle ----------------------------------------------------------------

    async def start(self) -> None:
        """Open storage, build every component and start their tasks."""
        if self._started:
            raise RuntimeError("the node is already started")
        self._started = True
        settings = self.settings
        logger.info(
            "node starting",
            extra={"event": "node.starting", "node_id": settings.node_id, "version": __version__,
                   "listen": f"{settings.bind_host}:{settings.api_port}",
                   "peers": [peer.node_id for peer in settings.peer_nodes]},
        )
        try:
            await self._build()
        except BaseException:
            await self._close_resources()
            raise
        await self._queue_backlog()

        if self._server is not None:
            sockets = self._sockets
            self._spawn("api", lambda: self._server.serve(sockets=sockets), critical=True)  # type: ignore[union-attr]
        self._spawn("peer_monitor", lambda: monitor_peers(
            self.peer_client, settings.communication.health_check_interval_seconds))  # type: ignore[arg-type]
        self._spawn("voting", self.voting.run)
        self._spawn("publisher", self._publish_loop)
        for collector in self.collectors:
            self._spawn(f"collector:{collector.name}", lambda c=collector: self._collect(c))
        for name, enabled in (("suricata", settings.suricata_enabled), ("zeek", settings.zeek_enabled)):
            if not enabled:
                self._components[f"collector:{name}"] = _Component(f"collector:{name}", state="disabled")
        logger.info(
            "node started",
            extra={"event": "node.started", "node_id": settings.node_id,
                   "collectors": [c.name for c in self.collectors],
                   "suricata_eve_path": str(settings.suricata_eve_path), "zeek_log_path": str(settings.zeek_log_path)},
        )

    async def _build(self) -> None:
        settings = self.settings
        self.database = await Database.open(settings.database_path, settings.node_id, clock=self._clock)
        self.events = EventRepository(self.database)
        self.alerts = AlertRepository(self.database)
        checkpoints = JsonFileCheckpointStore(settings.checkpoint_path)
        if settings.suricata_enabled:
            self.collectors.append(SuricataCollector.from_settings(settings, checkpoints))
        if settings.zeek_enabled:
            self.collectors.append(ZeekCollector.from_settings(settings, checkpoints))
        self.normalizer = EventNormalizer.from_settings(settings)
        self.detector = LocalDetector(settings.node_id, settings.detection, clock=self._clock)
        self.registry = PeerRegistry.from_settings(settings, clock=self._clock)
        self.peer_client = PeerClient.from_settings(settings, self.registry, transport=self._peer_transport)
        self.context = NodeContext.create(settings, self.database, self.registry, peer_client=self.peer_client,
                                          clock=self._clock)
        self.context.status = self.status_report
        self.context.problems = self.problems
        self.voting: VotingEngine = self.context.voting
        self.app = create_app(self.context)
        if self._serve_api:
            config = server_config(self.app, settings)  # refuses wildcard addresses
            if self._sockets is None:
                self._sockets = [bind_api_socket(settings)]
            self._server = _Server(config)

    async def run(self, stop: asyncio.Event | None = None) -> None:
        """Start, run until ``stop`` is set (or the API server stops), then shut down gracefully."""
        await self.start()
        waiters = [asyncio.create_task(self._critical_stop.wait())]
        if stop is not None:
            waiters.append(asyncio.create_task(stop.wait()))
        try:
            await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for waiter in waiters:
                waiter.cancel()
            await self.shutdown()
        if self._critical_stop.is_set() and not (stop is not None and stop.is_set()):
            api = self._components.get("api")
            raise NodeError(f"the API server stopped: {api.last_error if api else 'unknown reason'}")

    async def shutdown(self) -> None:
        """Stop gracefully within ``shutdown_timeout_seconds``. Safe to call more than once."""
        if self._shut_down or not self._started:
            return
        self._shut_down = True
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.settings.shutdown_timeout_seconds

        def remaining() -> float:
            return max(deadline - loop.time(), 0.0)

        logger.info("node stopping", extra={"event": "node.stopping", "node_id": self.settings.node_id})
        self._stopping.set()
        # 1. Collectors finish the batch in progress (offsets are committed after it).
        await self._wait_or_cancel([c for c in self._components.values() if c.name.startswith("collector:")],
                                   remaining())
        # 2. Alerts already queued get a chance to reach the peers.
        if self._publish_queue.qsize() or self._publishing is not None:
            try:
                await asyncio.wait_for(self._publish_queue.join(), remaining())
            except TimeoutError:
                logger.warning(
                    "stopping before every queued alert was sent; they are sent again at the next start",
                    extra={"event": "node.publish_unfinished", "queued": self._publish_queue.qsize(),
                           "in_progress": self._publishing.alert_id if self._publishing else None},
                )
        # 3. The API stops accepting requests and finishes the ones in progress.
        api = self._components.get("api")
        if self._server is not None and api is not None:
            self._server.should_exit = True
            await self._wait_or_cancel([api], max(remaining(), 1.0))
        # 4. Background work is cancelled.
        await self._wait_or_cancel(list(self._components.values()), 0)
        # 5. Offsets are saved and storage closed.
        await self._close_resources()
        logger.info(
            "node stopped",
            extra={"event": "node.stopped", "node_id": self.settings.node_id, **dataclasses.asdict(self.counters)},
        )

    async def _wait_or_cancel(self, components: list[_Component], timeout: float) -> None:
        tasks = [c.task for c in components if c.task is not None and not c.task.done()]
        if not tasks:
            return
        if timeout > 0:
            await asyncio.wait(tasks, timeout=timeout)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _close_resources(self) -> None:
        for collector in self.collectors:
            try:
                await asyncio.to_thread(collector.close)  # saves the committed offsets
            except Exception:  # noqa: BLE001 - keep closing the rest
                logger.exception("cannot close collector", extra={"event": "node.close_failed",
                                                                  "component": collector.name})
        if self.peer_client is not None:
            await self.peer_client.aclose()
        if self.database is not None:
            await self.database.close()
        for sock in self._sockets or ():
            sock.close()

    # Supervision --------------------------------------------------------------

    def _spawn(self, name: str, factory: Callable[[], Awaitable[None]], *, critical: bool = False) -> None:
        component = _Component(name, critical=critical)
        self._components[name] = component
        component.task = asyncio.create_task(self._supervise(component, factory), name=f"fogshield:{name}")

    async def _supervise(self, component: _Component, factory: Callable[[], Awaitable[None]]) -> None:
        delay = RESTART_DELAY_INITIAL_SECONDS
        while True:
            component.state = "running"
            try:
                await factory()
            except asyncio.CancelledError:
                component.state = "stopped"
                raise
            except Exception as exc:  # noqa: BLE001 - one failing part must not stop the node
                component.restarts += 1
                component.last_error = f"{type(exc).__name__}: {exc}"[:300]
                logger.exception(
                    "node component failed",
                    extra={"event": "node.task_failed", "component": component.name, "restarts": component.restarts,
                           "retry_in_seconds": None if component.critical else delay},
                )
                if not component.critical:
                    component.state = "restarting"
                    if await self._sleep_unless_stopping(delay):
                        component.state = "stopped"
                        return
                    delay = min(delay * 2, RESTART_DELAY_MAX_SECONDS)
                    continue
            component.state = "stopped"
            if component.critical and not self._stopping.is_set():
                component.last_error = component.last_error or "stopped unexpectedly"
                self._critical_stop.set()
            return

    async def _sleep_unless_stopping(self, seconds: float) -> bool:
        """Sleep, or return early if the node is stopping. True if it is stopping."""
        try:
            await asyncio.wait_for(self._stopping.wait(), seconds)
        except TimeoutError:
            return False
        return True

    # Pipeline -----------------------------------------------------------------

    async def _collect(self, collector: BaseCollector) -> None:
        """Read, process and commit batches until the node stops."""
        while not self._stopping.is_set():
            records = await asyncio.to_thread(collector.poll)
            if records and not await self._process(collector.name, records):
                return  # stopping before the batch was stored: it is read again after a restart
            await asyncio.to_thread(collector.commit)
            if not records:
                await self._sleep_unless_stopping(collector.poll_interval)

    async def _process(self, source: str, records: list[SourceRecord]) -> bool:
        """Normalise, store, detect, store alerts, queue them. False if interrupted by shutdown."""
        counters = self.counters
        result = self.normalizer.normalize_batch(records)
        events = sorted(result.events, key=lambda event: event.timestamp)
        counters.batches += 1
        counters.records += len(records)
        counters.events_rejected += len(result.rejected)

        summary = await self._store("events", self.events.add_many, events)
        if summary is None:
            return False
        inserted = set(summary.inserted)
        fresh = [event for event in events if event.event_id in inserted]  # replays are never re-detected
        counters.events_stored += len(fresh)
        counters.events_duplicate += len(events) - len(fresh)

        alerts = self.detector.process(fresh)
        if alerts:
            results = await self._store("alerts", self.alerts.add_many, alerts)
            if results is None:
                return False
            for alert, stored in zip(alerts, results, strict=True):
                if stored is StoreResult.INSERTED:
                    counters.alerts_raised += 1
                    logger.info(
                        "alert raised",
                        extra={"event": "node.alert_raised", "alert_id": alert.alert_id, "rule_id": alert.rule_id,
                               "severity": alert.severity.value, "assessment": alert.assessment.value,
                               "source_ip": str(alert.source_ip) if alert.source_ip else None},
                    )
                    self._queue_publication(alert)
        logger.debug(
            "batch processed",
            extra={"event": "node.batch", "source": source, "records": len(records), "stored": len(fresh),
                   "rejected": len(result.rejected), "alerts": len(alerts)},
        )
        return True

    async def _store[T](self, what: str, operation: Callable[[list], Awaitable[T]], items: list) -> T | None:
        """Run a storage operation until it succeeds; ``None`` if the node stops first."""
        delay = STORAGE_RETRY_INITIAL_SECONDS
        while True:
            try:
                outcome = await operation(items)
            except StorageError as exc:
                self.counters.storage_failures += 1
                self._storage_error = f"cannot store {what}: {exc}"[:300]
                logger.error(
                    "local storage failed; retrying the same batch",
                    extra={"event": "node.storage_failed", "what": what, "error": str(exc),
                           "retry_in_seconds": delay},
                )
                if await self._sleep_unless_stopping(delay):
                    return None
                delay = min(delay * 2, STORAGE_RETRY_MAX_SECONDS)
                continue
            self._storage_error = None
            return outcome

    # Publication --------------------------------------------------------------

    def _queue_publication(self, alert: Alert) -> None:
        if not self.settings.peer_nodes:
            return  # a node without peers works alone
        try:
            self._publish_queue.put_nowait(alert)
        except asyncio.QueueFull:
            self.counters.alerts_not_queued += 1
            logger.warning(
                "publication queue full; the alert is kept locally and published at the next start",
                extra={"event": "node.publish_queue_full", "alert_id": alert.alert_id},
            )

    async def _queue_backlog(self) -> None:
        """Queue own alerts that were stored but never put to a vote (interrupted publication)."""
        if not self.settings.peer_nodes or not self.settings.voting.open_rounds_for_local_alerts:
            return
        since = self._clock() - timedelta(seconds=PUBLISH_BACKLOG_SECONDS)
        try:
            pending = await self.alerts.without_vote_round(since=since, limit=PUBLISH_QUEUE_SIZE)
        except StorageError as exc:
            logger.error("cannot read unpublished alerts", extra={"event": "node.backlog_failed", "error": str(exc)})
            return
        for alert in pending:
            self._queue_publication(alert)
        if pending:
            logger.info("publishing alerts left from the previous run",
                        extra={"event": "node.publish_backlog", "alerts": len(pending)})

    async def _publish_loop(self) -> None:
        while True:
            alert = await self._publish_queue.get()
            self._publishing = alert
            try:
                await self._publish(alert)
            except Exception:  # noqa: BLE001 - one alert must not stop publication
                logger.exception("cannot publish alert", extra={"event": "node.publish_failed",
                                                                "alert_id": alert.alert_id})
            finally:
                self._publishing = None
                self._publish_queue.task_done()

    async def _publish(self, alert: Alert) -> None:
        """Share a new local alert with the peers and, by default, put it to a vote."""
        if self.settings.voting.open_rounds_for_local_alerts:
            try:
                round_ = await self.voting.open_round(alert.alert_id)  # sends the alert, then the round
            except VotingError as exc:
                logger.info("alert not put to a vote", extra={"event": "node.vote_not_opened",
                                                              "alert_id": alert.alert_id, "reason": str(exc)})
            else:
                self.counters.alerts_published += 1
                logger.info("alert shared and put to a vote",
                            extra={"event": "node.alert_published", "alert_id": alert.alert_id,
                                   "round_id": round_.round_id, "closes_at": round_.closes_at.isoformat()})
                return
        await self.peer_client.broadcast_alert(alert)  # type: ignore[union-attr]
        self.counters.alerts_published += 1
        logger.info("alert shared", extra={"event": "node.alert_published", "alert_id": alert.alert_id})

    # Status -------------------------------------------------------------------

    def problems(self) -> list[str]:
        """Components currently failing (shown by ``GET /health``)."""
        found = [f"{c.name}: restarting after an error ({c.last_error})"
                 for c in self._components.values() if c.state == "restarting"]
        if self._storage_error is not None:
            found.append(f"storage: {self._storage_error}")
        return found

    def components(self) -> list[ComponentStatus]:
        return [component.status() for component in self._components.values()]

    async def status_report(self) -> StatusReport:
        """Everything ``GET /status`` reports."""
        collectors = await asyncio.to_thread(
            lambda: {c.name: dataclasses.asdict(c.stats) for c in self.collectors}
        )
        storage: dict[str, int] = {}
        try:
            storage = {
                "events": await self.events.count(),
                "alerts": await self.alerts.count(),
                "peer_alerts": await PeerAlertRepository(self.database).count(),  # type: ignore[arg-type]
                "voting_rounds": await self.voting.repository.count_rounds(),
                "votes": await self.voting.repository.count(),
            }
            by_severity = await self.alerts.count_by_severity()
        except StorageError:
            by_severity = {}  # reported by /health; the rest of the status is still useful
        now = self._clock()
        return StatusReport(
            node_id=self.settings.node_id,
            node_name=self.settings.node_name,
            version=__version__,
            started_at=self.context.started_at,
            checked_at=now,
            uptime_seconds=round((now - self.context.started_at).total_seconds(), 3),
            components=self.components(),
            collectors=collectors,
            pipeline=dataclasses.asdict(self.counters),
            normalizer=dataclasses.asdict(self.normalizer.stats),
            detector=dataclasses.asdict(self.detector.stats),
            publish_queue=self._publish_queue.qsize(),
            peers_online=self.registry.online_count,
            peers_total=len(self.registry.states()),
            outbox=self.peer_client.outbox_sizes() if self.peer_client else {},
            storage=storage,
            alerts_by_severity=by_severity,
        )
