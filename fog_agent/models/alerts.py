"""Security alert model.

An :class:`Alert` is produced by a node's local detection engine and may be
shared with peer nodes. Because peers send alerts over the network, every
field is bounded (string lengths, list sizes, evidence size) to limit the
damage a malformed or oversized message can do.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from fog_agent.models.common import (
    HexDigest,
    IPAddress,
    NodeId,
    Port,
    Protocol,
    RuleId,
    Severity,
    UtcDatetime,
    canonical_json,
    stable_hash,
)
from fog_agent.models.votes import RoundResult, TallyOutcome

#: Upper bound on the canonical JSON size of ``Alert.evidence``.
MAX_EVIDENCE_BYTES = 16 * 1024

#: Upper bound on how many local event identifiers an alert may reference.
MAX_EVENT_REFERENCES = 50


class AlertCategory(StrEnum):
    """Broad class of the detection that produced the alert."""

    REPEATED_CONNECTIONS = "repeated_connections"
    SUSPICIOUS_DNS = "suspicious_dns"
    IDS_SIGNATURE = "ids_signature"
    TRAFFIC_ANOMALY = "traffic_anomaly"
    OTHER = "other"


class AlertAssessment(StrEnum):
    """How well an alert is substantiated. None of these levels is proof of an attack.

    The levels are ordered: a later one is better supported than an earlier one.
    """

    #: A heuristic matched. The activity is suspicious but weakly supported and
    #: has a plausible benign explanation.
    OBSERVED = "observed_suspicious_activity"
    #: This node alone has strong evidence: high confidence, repeated, or
    #: corroborated by several independent local indicators.
    LOCALLY_DETECTED = "locally_detected_threat"
    #: Peer nodes voted to confirm the alert. This level is never stated by an
    #: alert itself: it is derived from a final :class:`RoundResult` (see
    #: :func:`effective_assessment`), so no single node can claim it.
    COLLABORATIVELY_CONFIRMED = "collaboratively_confirmed_threat"

    @property
    def rank(self) -> int:
        return list(type(self)).index(self)


def compute_alert_id(origin_node_id: str, rule_id: str, dedup_key: str) -> str:
    """Deterministic alert identifier.

    ``dedup_key`` is chosen by the detection rule and should identify "the same
    finding", typically the offending indicator plus a time bucket, for example
    ``"198.51.100.7|2026-11-28T14:05"``. Re-detecting the same finding then
    produces the same ``alert_id``, so storage and peers can drop duplicates.
    """
    return stable_hash("alert", origin_node_id, rule_id, dedup_key)


class Alert(BaseModel):
    """A structured security alert raised by one node's local detection."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: HexDigest
    origin_node_id: NodeId
    rule_id: RuleId
    category: AlertCategory
    severity: Severity
    #: The origin node's own assessment: observed or locally detected, never confirmed.
    assessment: AlertAssessment
    #: Heuristic confidence in [0, 1] that the activity is malicious. Not a probability.
    confidence: Annotated[float, Field(ge=0.0, le=1.0, allow_inf_nan=False)]
    title: Annotated[str, Field(min_length=1, max_length=200)]
    description: Annotated[str, Field(max_length=2000)] = ""
    #: When the detector raised the alert (wall clock of the origin node).
    created_at: UtcDatetime
    #: Event-time span of the evidence behind the alert.
    first_seen: UtcDatetime
    last_seen: UtcDatetime
    source_ip: IPAddress | None = None
    destination_ip: IPAddress | None = None
    destination_port: Port | None = None
    protocol: Protocol | None = None
    #: Identifiers of the origin node's local events that triggered the alert.
    #: Peers cannot resolve them; they are kept for audit on the origin node.
    event_ids: Annotated[list[HexDigest], Field(max_length=MAX_EVENT_REFERENCES)] = []
    #: Small, rule-specific facts supporting the alert (counts, thresholds, names).
    evidence: dict[str, JsonValue] = {}

    @field_validator("evidence")
    @classmethod
    def _bound_evidence_size(cls, value: dict[str, JsonValue]) -> dict[str, JsonValue]:
        size = len(canonical_json(value).encode("utf-8"))
        if size > MAX_EVIDENCE_BYTES:
            raise ValueError(f"evidence is {size} bytes; the limit is {MAX_EVIDENCE_BYTES}")
        return value

    @field_validator("assessment")
    @classmethod
    def _not_self_confirmed(cls, value: AlertAssessment) -> AlertAssessment:
        if value is AlertAssessment.COLLABORATIVELY_CONFIRMED:
            raise ValueError("an alert cannot claim collaborative confirmation; only peer votes establish it")
        return value

    @model_validator(mode="after")
    def _ordered_time_span(self) -> Alert:
        if self.first_seen > self.last_seen:
            raise ValueError("first_seen is after last_seen")
        return self


def effective_assessment(alert: Alert, result: RoundResult | None = None) -> AlertAssessment:
    """Current standing of ``alert``: its own assessment, upgraded only by a final confirming vote.

    Only a round whose result is *final* (closed with the quorum reached) and
    *confirmed* makes an alert a collaboratively confirmed threat. Provisional
    results, rounds without enough participation, and rejected or
    inconclusive outcomes leave the origin node's assessment as it is;
    consumers should show the round result next to it.
    """
    if result is None:
        return alert.assessment
    if result.alert_id != alert.alert_id:
        raise ValueError("the round result is for a different alert")
    if result.final_outcome is TallyOutcome.CONFIRMED:
        return AlertAssessment.COLLABORATIVELY_CONFIRMED
    return alert.assessment
