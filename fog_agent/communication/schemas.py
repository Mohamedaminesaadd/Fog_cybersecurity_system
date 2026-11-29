"""Request/response schemas of the node API and the communication settings.

Shared by the server (``api.py``) and the client (``peer_client.py``), so
both sides validate the same shapes.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from fog_agent.models.alerts import Alert
from fog_agent.models.common import IPAddress, NodeId, Port, Protocol, Severity, UtcDatetime
from fog_agent.models.events import EventSource, EventType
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
    #: ``degraded`` if local storage is unavailable or a component is failing
    #: (see ``problems``). Offline peers do not degrade a node: it keeps
    #: detecting on its own.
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
    #: Components currently failing, e.g. ``"collector:suricata restarting after an error"``.
    problems: list[str] = []


class RoundDetail(BaseModel):
    """Answer to ``GET /rounds/{round_id}``: this node's own result and the votes behind it."""

    result: RoundResult
    #: Votes this node accepted in the round, by voter.
    votes: list[Vote]
    #: Votes refused because their voter had already voted differently (equivocation).
    conflicting_votes: list[Vote] = []


class ComponentStatus(BaseModel):
    """One part of the running node (collector, pipeline, publisher, voting, API...)."""

    name: str
    state: Literal["running", "restarting", "stopped", "disabled"]
    #: Times the component failed and was restarted.
    restarts: int = 0
    last_error: str | None = None


class StatusReport(BaseModel):
    """Answer to ``GET /status``: what this node's pipeline has done since it started."""

    node_id: NodeId
    node_name: str
    version: str
    started_at: UtcDatetime
    checked_at: UtcDatetime
    uptime_seconds: float
    components: list[ComponentStatus]
    #: Counters per collector (lines read, records, malformed lines, rotations...).
    collectors: dict[str, dict[str, int]]
    #: Pipeline counters: events stored and duplicates, alerts raised and published, failures.
    pipeline: dict[str, int]
    normalizer: dict[str, int]
    detector: dict[str, int]
    #: Local alerts waiting to be sent to the peers.
    publish_queue: int
    peers_online: int
    peers_total: int
    outbox: dict[str, int] = {}
    #: Rows held in this node's database: events, alerts, peer_alerts, voting_rounds, votes.
    storage: dict[str, int] = {}
    #: This node's own alerts per severity (exact counts from its database).
    alerts_by_severity: dict[str, int] = {}


class EventSummary(BaseModel):
    """One stored event without its raw sensor record (``GET /events``)."""

    event_id: str
    node_id: NodeId
    timestamp: UtcDatetime
    source: EventSource
    event_type: EventType
    source_ip: IPAddress | None = None
    destination_ip: IPAddress | None = None
    source_port: Port | None = None
    destination_port: Port | None = None
    protocol: Protocol | None = None
    severity: Severity | None = None


class EventList(BaseModel):
    """Answer to ``GET /events``: this node's own events, newest first."""

    node_id: NodeId
    events: list[EventSummary]


class TimelineBucket(BaseModel):
    #: Start of the hour (event time, UTC).
    hour: UtcDatetime
    source: EventSource
    count: int


class EventTimeline(BaseModel):
    """Answer to ``GET /events/timeline``: this node's events per hour and sensor (exact counts)."""

    node_id: NodeId
    since: UtcDatetime
    buckets: list[TimelineBucket]
