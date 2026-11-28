"""HTTP API of one fog node (FastAPI). Every node runs its own; there is no central server.

Endpoints
---------
=============================  ===================================================
``GET /health``                node status, storage status, peer reachability
``GET /status``                pipeline counters and component states (when run by a FogNode)
``GET /nodes``                 this node and every configured peer with its last known status
``POST /alerts``               a peer submits one of *its own* alerts
``GET /alerts``                this node's own alerts (``scope=local``) or received ones (``scope=peer``)
``POST /rounds``               a peer announces a voting round *it opened*
``POST /votes``                a peer submits *its own* vote in a round
``GET /rounds``                this node's results for its known rounds (``?alert_id=``)
``GET /rounds/{round_id}``     this node's result for one round, with the votes behind it
``POST /alerts/{id}/rounds``   **this node only**: open a voting round on an alert it holds
=============================  ===================================================

Access control
--------------
Every request must come from a configured peer or from this node itself, as
identified by the :class:`~fog_agent.communication.auth.PeerAuthenticator`
(today: WireGuard source address). Anything else gets ``403``. A peer may
only submit alerts it originated and votes it cast; claiming another node's
identity is refused. ``POST /alerts``, ``/rounds`` and ``/votes`` are for
peers only; opening a round through the API is for this node itself (an
operator on the node), since peers announce their own rounds.

Answers to submissions
----------------------
``201`` stored (``inserted``) · ``200`` already known or superseded
(``duplicate``, ``stale``, ``updated``) · ``403`` wrong sender or voter not
eligible · ``409`` conflicts with the stored version, or the round is closed ·
``413`` body too large · ``422`` invalid content or timestamp too far in the
future · ``503`` storage unavailable. Re-sending the same message is always safe.

The interactive documentation pages (``/docs``, ``/openapi.json``) are disabled
to keep the attack surface minimal.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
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
from fog_agent.communication.schemas import (
    NODE_HEADER,
    AlertList,
    AlertRecord,
    HealthReport,
    RoundDetail,
    StatusReport,
    SubmissionResult,
)
from fog_agent.models.alerts import Alert
from fog_agent.models.common import HexDigest, IPAddress, utc_now
from fog_agent.models.node import NodeInfo, NodeStatus
from fog_agent.models.votes import RoundResult, Vote, VotingRound
from fog_agent.storage import (
    AlertRepository,
    Database,
    PeerAlertRepository,
    RoundStoreResult,
    StorageError,
    StoreResult,
    VoteStoreResult,
)
from fog_agent.voting import (
    InvalidRoundError,
    NotEligibleError,
    RoundConflictError,
    UnknownAlertError,
    VotingEngine,
    VotingError,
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
    voting: VotingEngine
    peer_client: PeerClient | None = None
    clock: Callable[[], datetime] = utc_now
    started_at: datetime = field(default_factory=utc_now)
    #: Set by the running node: its pipeline status (``GET /status``).
    status: Callable[[], Awaitable[StatusReport]] | None = None
    #: Set by the running node: components currently failing (reported by ``GET /health``).
    problems: Callable[[], list[str]] = list

    @classmethod
    def create(
        cls,
        settings: Settings,
        database: Database,
        registry: PeerRegistry,
        *,
        peer_client: PeerClient | None = None,
        voting: VotingEngine | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> NodeContext:
        if voting is None:
            voting = VotingEngine.from_settings(settings, database, transport=peer_client, clock=clock)
        return cls(
            settings=settings,
            database=database,
            registry=registry,
            authenticator=SourceAddressAuthenticator.from_settings(settings),
            voting=voting,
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
    voting = context.voting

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

    @app.exception_handler(VotingError)
    async def voting_refused(request: Request, exc: VotingError) -> JSONResponse:
        status = _VOTING_ERROR_STATUS.get(type(exc), 409)
        logger.warning(
            "voting request refused",
            extra={"event": "api.voting_refused", "path": request.url.path, "status": status, "reason": str(exc)},
        )
        return JSONResponse({"detail": str(exc)}, status_code=status)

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
            raise HTTPException(403, "only peer nodes submit alerts, rounds and votes")
        return caller

    async def identify_self(caller: Caller = Depends(identify)) -> Caller:
        if not caller.is_self:
            raise HTTPException(403, "only this node itself opens rounds here; peers announce theirs with POST /rounds")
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
        problems = context.problems()
        return HealthReport(
            node_id=settings.node_id,
            node_name=settings.node_name,
            status="ok" if database_ok and not problems else "degraded",
            version=__version__,
            started_at=context.started_at,
            checked_at=now,
            uptime_seconds=round((now - context.started_at).total_seconds(), 3),
            database="ok" if database_ok else "unavailable",
            peers_online=context.registry.online_count,
            peers_total=len(context.registry.states()),
            outbox=context.peer_client.outbox_sizes() if context.peer_client else {},
            problems=problems,
        )

    @app.get("/status", response_model=StatusReport)
    async def status(caller: Caller = Depends(identify)) -> StatusReport:
        if context.status is None:
            raise HTTPException(404, "this API is not run by a node pipeline")
        return await context.status()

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
        else:
            voting.notify()  # a round may be waiting for this alert before this node can vote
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
        "/rounds",
        status_code=201,
        response_model=SubmissionResult,
        responses={200: {"description": "duplicate, or merged with the stored round"},
                   409: {"description": "contradicts what this node holds"}},
    )
    async def receive_round(
        round_: VotingRound, response: Response, sender: Caller = Depends(identify_peer)
    ) -> SubmissionResult:
        if round_.initiator_node_id != sender.node_id:
            logger.warning(
                "refusing round announced on behalf of another node",
                extra={"event": "api.round_initiator_mismatch", "sender": sender.node_id,
                       "initiator_node_id": round_.initiator_node_id, "round_id": round_.round_id},
            )
            raise HTTPException(403, "a node may only announce voting rounds it opened")
        reject_future(round_.opened_at, "opened_at")
        result = await voting.receive_round(round_, sender=sender.node_id)
        if result is not RoundStoreResult.INSERTED:
            response.status_code = 200
        status = "stale" if result is RoundStoreResult.KEPT else result.value
        return SubmissionResult(status=status, id=round_.round_id)

    @app.post(
        "/votes",
        status_code=201,
        response_model=SubmissionResult,
        responses={200: {"description": "duplicate"},
                   409: {"description": "another vote by this voter in the round, or the round is closed"}},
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
        reject_future(vote.timestamp, "timestamp")
        result = await voting.receive_vote(vote, sender=sender.node_id)
        logger.info(
            "vote received from peer",
            extra={"event": "api.vote_received", "sender": sender.node_id, "alert_id": vote.alert_id,
                   "round": vote.round, "decision": vote.decision.value, "vote_id": vote.vote_id,
                   "result": result.value},
        )
        if result is VoteStoreResult.CONFLICT:
            raise HTTPException(409, "this node already holds a different vote from this voter in this round")
        if result is VoteStoreResult.LATE:
            raise HTTPException(409, "the round is closed, or the vote was cast after its deadline")
        if result is VoteStoreResult.DUPLICATE:
            response.status_code = 200
        return SubmissionResult(status=result.value, id=vote.vote_id)

    @app.get("/rounds", response_model=list[RoundResult])
    async def list_rounds(
        caller: Caller = Depends(identify),
        alert_id: HexDigest | None = None,
        limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    ) -> list[RoundResult]:
        return await voting.list_results(alert_id=alert_id, limit=limit)

    @app.get("/rounds/{round_id}", response_model=RoundDetail)
    async def round_detail(round_id: HexDigest, caller: Caller = Depends(identify)) -> RoundDetail:
        result = await voting.result(round_id)
        if result is None:
            raise HTTPException(404, "this node knows no such round")
        return RoundDetail(
            result=result,
            votes=await voting.repository.for_round(round_id),
            conflicting_votes=await voting.repository.conflicting_votes(round_id),
        )

    @app.post("/alerts/{alert_id}/rounds", status_code=201, response_model=VotingRound)
    async def open_round(
        alert_id: HexDigest,
        caller: Caller = Depends(identify_self),
        timeout_seconds: Annotated[float | None, Query(gt=0)] = None,
    ) -> VotingRound:
        return await voting.open_round(alert_id, timeout_seconds=timeout_seconds)

    return app


_VOTING_ERROR_STATUS: dict[type[VotingError], int] = {
    UnknownAlertError: 404,
    NotEligibleError: 403,
    InvalidRoundError: 422,
    RoundConflictError: 409,
}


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
