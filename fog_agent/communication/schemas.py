"""Request/response schemas of the node API and the communication settings.

Shared by the server (``api.py``) and the client (``peer_client.py``), so
both sides validate the same shapes.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from fog_agent.models.alerts import Alert
from fog_agent.models.common import NodeId, UtcDatetime
from fog_agent.models.votes import RoundResult, Vote

#: Header in which a node names itself. Informational today (identity comes from
#: the source address); a mismatch with the address is refused.
NODE_HEADER = "X-FogShield-Node"


class CommunicationConfig(BaseModel):
    """Peer communication settings, e.g. ``COMMUNICATION__MAX_ATTEMPTS=5``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    #: Attempts per message and peer before it is queued for later.
    max_attempts: Annotated[int, Field(ge=1, le=10)] = 3
    #: Delay before the first retry; doubled on each retry, up to backoff_max_seconds.
    backoff_initial_seconds: Annotated[float, Field(gt=0, le=60)] = 0.5
    backoff_max_seconds: Annotated[float, Field(gt=0, le=300)] = 5.0
    #: After a peer is found unreachable, wait this long before contacting it
    #: again; doubled after each further failure, up to offline_retry_max_seconds.
    offline_retry_initial_seconds: Annotated[float, Field(gt=0, le=3600)] = 5.0
    offline_retry_max_seconds: Annotated[float, Field(gt=0, le=86_400)] = 300.0
    #: How often the node checks its peers' health and retries queued messages.
    health_check_interval_seconds: Annotated[float, Field(gt=0, le=3600)] = 15.0
    #: Undelivered messages kept per peer (oldest dropped first); 0 disables the outbox.
    outbox_size: Annotated[int, Field(ge=0, le=100_000)] = 1000
    #: Alerts, rounds and votes timestamped further in the future than this are refused.
    max_clock_skew_seconds: Annotated[float, Field(ge=0, le=86_400)] = 300.0
    #: Largest request body the API accepts.
    max_request_bytes: Annotated[int, Field(ge=1024, le=10 * 1024 * 1024)] = 256 * 1024

    @model_validator(mode="after")
    def _ordered_bounds(self) -> CommunicationConfig:
        if self.backoff_initial_seconds > self.backoff_max_seconds:
            raise ValueError("backoff_initial_seconds exceeds backoff_max_seconds")
        if self.offline_retry_initial_seconds > self.offline_retry_max_seconds:
            raise ValueError("offline_retry_initial_seconds exceeds offline_retry_max_seconds")
        return self


class SubmissionResult(BaseModel):
    """Answer to ``POST /alerts``, ``POST /rounds`` and ``POST /votes``."""

    status: Literal["inserted", "updated", "duplicate", "stale"]
    id: str


class AlertRecord(BaseModel):
    alert: Alert
    #: Set for alerts received from a peer.
    received_from: NodeId | None = None
    received_at: UtcDatetime | None = None


class AlertList(BaseModel):
    """Answer to ``GET /alerts``."""

    node_id: NodeId
    scope: Literal["local", "peer"]
    alerts: list[AlertRecord]


class HealthReport(BaseModel):
    """Answer to ``GET /health``."""

    node_id: NodeId
    node_name: str
    #: ``degraded`` if local storage is unavailable. Offline peers do not
    #: degrade a node: it keeps detecting on its own.
    status: Literal["ok", "degraded"]
    version: str
    started_at: UtcDatetime
    checked_at: UtcDatetime
    uptime_seconds: float
    database: Literal["ok", "unavailable"]
    peers_online: int
    peers_total: int
    #: Messages waiting for an unreachable peer, per peer.
    outbox: dict[str, int] = {}


class RoundDetail(BaseModel):
    """Answer to ``GET /rounds/{round_id}``: this node's own result and the votes behind it."""

    result: RoundResult
    #: Votes this node accepted in the round, by voter.
    votes: list[Vote]
    #: Votes refused because their voter had already voted differently (equivocation).
    conflicting_votes: list[Vote] = []
