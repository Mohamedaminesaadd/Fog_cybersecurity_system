"""Security alert model.

An :class:`Alert` is produced by a node's local detection engine and may be
shared with peer nodes. Because peers send alerts over the network, every
field is bounded (string lengths, list sizes, evidence size) to limit the
damage a malformed or oversized message can do.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, JsonValue, field_validator

from fog_agent.models.common import (
    HexDigest,
    NodeId,
    Port,
    Protocol,
    RuleId,
    Severity,
    UtcDatetime,
    canonical_json,
    stable_hash,
)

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
    title: Annotated[str, Field(min_length=1, max_length=200)]
    description: Annotated[str, Field(max_length=2000)] = ""
    created_at: UtcDatetime
    source_ip: IPvAnyAddress | None = None
    destination_ip: IPvAnyAddress | None = None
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
