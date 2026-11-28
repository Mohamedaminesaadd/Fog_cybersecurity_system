"""HTTP API of one fog node (FastAPI). Every node runs its own; there is no central server.

Endpoints
---------
=================  ===========================================================
``GET /health``    node status, storage status, peer reachability
``GET /nodes``     this node and every configured peer with its last known status
``POST /alerts``   a peer submits one of *its own* alerts
``GET /alerts``    this node's own alerts (``scope=local``) or received ones (``scope=peer``)
``POST /votes``    a peer submits *its own* vote on an alert
=================  ===========================================================

Access control
--------------
Every request must come from a configured peer or from this node itself, as
identified by the :class:`~fog_agent.communication.auth.PeerAuthenticator`
(today: WireGuard source address). Anything else gets ``403``. A peer may
only submit alerts it originated and votes it cast; claiming another node's
identity is refused. ``POST`` endpoints are for peers only.

Answers to submissions
----------------------
``201`` stored (``inserted``) · ``200`` already known or superseded
(``duplicate``, ``stale``, ``updated``) · ``403`` wrong sender ·
``409`` conflicts with the stored version · ``413`` body too large ·
``422`` invalid content or timestamp too far in the future · ``503`` storage unavailable.
Re-sending the same message is always safe.

The interactive documentation pages (``/docs``, ``/openapi.json``) are disabled
to keep the attack surface minimal.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import TYPE_CHECKING, Annotated, Literal

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from fog_agent import __version__
from fog_agent.communication.auth import Caller, PeerAuthenticator, SourceAddressAuthenticator
from fog_agent.communication.schemas import NODE_HEADER, AlertList, AlertRecord, HealthReport, SubmissionResult
from fog_agent.models.alerts import Alert
from fog_agent.models.common import IPAddress, utc_now
from fog_agent.models.node import NodeInfo, NodeStatus
from fog_agent.models.votes import Vote
from fog_agent.storage import (
    AlertRepository,
    Database,
    PeerAlertRepository,
    StorageError,
    StoreResult,
    VoteRepository,
    VoteStoreResult,
)

if TYPE_CHECKING:
    from fog_agent.communication.peer_client import PeerClient, PeerRegistry
    from fog_agent.config.settings import Settings

logger = logging.getLogger(__name__)


@dataclass
class NodeContext:
    """Everything the API needs from the running node."""

    settings: Settings
    database: Database
    registry: PeerRegistry
    authenticator: PeerAuthenticator
    peer_client: PeerClient | None = None
    clock: Callable[[], datetime] = utc_now
    started_at: datetime = field(default_factory=utc_now)

    @classmethod
    def create(
        cls,
        settings: Settings,
        database: Database,
        registry: PeerRegistry,
        *,
        peer_client: PeerClient | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> NodeContext:
        return cls(
            settings=settings,
            database=database,
            registry=registry,
            authenticator=SourceAddressAuthenticator.from_settings(settings),
            peer_client=peer_client,
            clock=clock,
            started_at=clock(),
        )


class RequestSizeLimit:
    """Refuse request bodies larger than ``max_bytes`` before they are buffered."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self.max_bytes):
            await self._too_large()(scope, receive, send)
            return
        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise HTTPException(413, f"request body exceeds {self.max_bytes} bytes")
            return message

        await self.app(scope, limited_receive, send)

    def _too_large(self) -> JSONResponse:
        return JSONResponse({"detail": f"request body exceeds {self.max_bytes} bytes"}, status_code=413)


def create_app(context: NodeContext) -> FastAPI:
    """Build the API of one node."""
    settings = context.settings
    config = settings.communication
    own_alerts = AlertRepository(context.database)
    peer_alerts = PeerAlertRepository(context.database)
    votes = VoteRepository(context.database)

    app = FastAPI(
        title=f"FogShield node {settings.node_id}",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.context = context
    app.add_middleware(RequestSizeLimit, max_bytes=config.max_request_bytes)

    @app.exception_handler(StorageError)
    async def storage_unavailable(request: Request, exc: StorageError) -> JSONResponse:
        logger.error(
            "storage error while serving request",
            extra={"event": "api.storage_error", "path": request.url.path, "error": str(exc)},
        )
        return JSONResponse({"detail": "local storage unavailable"}, status_code=503)

    async def identify(request: Request) -> Caller:
        caller = await context.authenticator.identify(request)
        client = request.client.host if request.client else None
        if caller is None:
            logger.warning(
                "refusing request from an unknown address",
                extra={"event": "api.unknown_caller", "client": client, "path": request.url.path},
            )
            raise HTTPException(403, "caller is not a known fog node")
        claimed = request.headers.get(NODE_HEADER)
        if claimed is not None and claimed != caller.node_id:
            logger.warning(
                "refusing request whose claimed node does not match its address",
                extra={"event": "api.identity_mismatch", "client": client, "claimed": claimed[:64],
                       "identified": caller.node_id},
            )
            raise HTTPException(403, f"{NODE_HEADER} does not match the caller's address")
        if not caller.is_self:
            context.registry.mark_success(caller.node_id)  # inbound traffic: the peer is up
        return caller

    async def identify_peer(caller: Caller = Depends(identify)) -> Caller:
        if caller.is_self:
            raise HTTPException(403, "only peer nodes submit alerts and votes")
        return caller

    # Note: dependencies use the ``= Depends(...)`` form on purpose. With postponed
    # annotations, FastAPI cannot resolve ``Annotated[..., Depends(identify)]``
    # when ``identify`` is a local function, and would treat it as a query parameter.

    def reject_future(timestamp: datetime, field_name: str) -> None:
        limit = context.clock() + timedelta(seconds=config.max_clock_skew_seconds)
        if timestamp > limit:
            raise HTTPException(
                422,
                f"{field_name} is in the future beyond the allowed clock skew "
                f"({config.max_clock_skew_seconds:g} s); check the sender's clock",
            )

    @app.get("/health", response_model=HealthReport)
    async def health(caller: Caller = Depends(identify)) -> HealthReport:
        now = context.clock()
        database_ok = await context.database.ping()
        return HealthReport(
            node_id=settings.node_id,
            node_name=settings.node_name,
            status="ok" if database_ok else "degraded",
            version=__version__,
            started_at=context.started_at,
            checked_at=now,
            uptime_seconds=round((now - context.started_at).total_seconds(), 3),
            database="ok" if database_ok else "unavailable",
            peers_online=context.registry.online_count,
            peers_total=len(context.registry.states()),
            outbox=context.peer_client.outbox_sizes() if context.peer_client else {},
        )

    @app.get("/nodes", response_model=list[NodeInfo])
    async def nodes(caller: Caller = Depends(identify)) -> list[NodeInfo]:
        this_node = NodeInfo(
            node_id=settings.node_id,
            address=settings.node_ip,
            port=settings.api_port,
            is_self=True,
            status=NodeStatus.ONLINE,
            node_name=settings.node_name,
            last_seen=context.clock(),
        )
        return [this_node, *(context.registry.node_info(state) for state in context.registry.states())]

    @app.post(
        "/alerts",
        status_code=201,
        response_model=SubmissionResult,
        responses={200: {"description": "already received"}, 409: {"description": "conflicts with stored version"}},
    )
    async def receive_alert(
        alert: Alert, response: Response, sender: Caller = Depends(identify_peer)
    ) -> SubmissionResult:
        if alert.origin_node_id != sender.node_id:
            logger.warning(
                "refusing alert submitted on behalf of another node",
                extra={"event": "api.alert_origin_mismatch", "sender": sender.node_id,
                       "origin_node_id": alert.origin_node_id, "alert_id": alert.alert_id},
            )
            raise HTTPException(403, "a node may only submit alerts it originated")
        reject_future(alert.created_at, "created_at")
        result = await peer_alerts.add(alert, received_from=sender.node_id)
        logger.info(
            "alert received from peer",
            extra={"event": "api.alert_received", "sender": sender.node_id, "alert_id": alert.alert_id,
                   "rule_id": alert.rule_id, "result": result.value},
        )
        if result is StoreResult.CONFLICT:
            raise HTTPException(409, "an alert with this id and different content was already received")
        if result is StoreResult.DUPLICATE:
            response.status_code = 200
        return SubmissionResult(status=result.value, id=alert.alert_id)

    @app.get("/alerts", response_model=AlertList)
    async def list_alerts(
        caller: Caller = Depends(identify),
        scope: Literal["local", "peer"] = "local",
        since: AwareDatetime | None = None,
        source_ip: IPAddress | None = None,
        limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    ) -> AlertList:
        ip = str(source_ip) if source_ip is not None else None
        if scope == "local":
            records = [AlertRecord(alert=a) for a in await own_alerts.query(since=since, source_ip=ip, limit=limit)]
        else:
            received = await peer_alerts.query(since=since, source_ip=ip, limit=limit)
            records = [AlertRecord(alert=r.alert, received_from=r.received_from, received_at=r.received_at)
                       for r in received]
        return AlertList(node_id=settings.node_id, scope=scope, alerts=records)

    @app.post(
        "/votes",
        status_code=201,
        response_model=SubmissionResult,
        responses={200: {"description": "duplicate, stale or updated"}, 409: {"description": "contradicts stored vote"}},
    )
    async def receive_vote(
        vote: Vote, response: Response, sender: Caller = Depends(identify_peer)
    ) -> SubmissionResult:
        if vote.voter_node_id != sender.node_id:
            logger.warning(
                "refusing vote submitted on behalf of another node",
                extra={"event": "api.vote_voter_mismatch", "sender": sender.node_id,
                       "voter_node_id": vote.voter_node_id, "alert_id": vote.alert_id},
            )
            raise HTTPException(403, "a node may only submit its own votes")
        reject_future(vote.cast_at, "cast_at")
        result = await votes.record(vote)
        logger.info(
            "vote received from peer",
            extra={"event": "api.vote_received", "sender": sender.node_id, "alert_id": vote.alert_id,
                   "decision": vote.decision.value, "revision": vote.revision, "result": result.value},
        )
        if result is VoteStoreResult.CONFLICT:
            raise HTTPException(409, "this vote contradicts a stored vote with the same revision")
        if result is not VoteStoreResult.INSERTED:
            response.status_code = 200
        return SubmissionResult(status=result.value, id=vote.alert_id)

    return app


def server_config(app: FastAPI, settings: Settings) -> uvicorn.Config:
    """Uvicorn settings: bound to NODE_IP only, never trusting proxy headers."""
    host = settings.bind_host
    if ip_address(host).is_unspecified:
        raise ValueError("refusing to bind the API to a wildcard address; NODE_IP must be the WireGuard IP")
    return uvicorn.Config(
        app,
        host=host,
        port=settings.api_port,
        # Identity comes from the source address: X-Forwarded-For must never override it.
        proxy_headers=False,
        server_header=False,
        log_config=None,  # keep FogShield's JSON logging
        access_log=False,
        lifespan="off",
        limit_concurrency=100,
        timeout_keep_alive=5,
        timeout_graceful_shutdown=5,
    )
