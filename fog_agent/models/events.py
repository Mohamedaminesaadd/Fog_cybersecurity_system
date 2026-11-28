"""Unified security event model.

Every record collected from Suricata or Zeek is normalised into a
:class:`SecurityEvent` before it is stored or analysed. The original record is
kept verbatim in ``raw_event`` so no information is lost by normalisation.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Any

from pydantic import (
    BaseModel,
    ConfigDict,
    JsonValue,
    StringConstraints,
    model_validator,
)

from fog_agent.models.common import (
    HexDigest,
    IPAddress,
    NodeId,
    Port,
    Protocol,
    Severity,
    UtcDatetime,
    stable_hash,
)


class EventSource(StrEnum):
    """Sensor that produced the event."""

    SURICATA = "suricata"
    ZEEK = "zeek"


#: Dotted, lower-case event type such as ``suricata.alert`` or ``zeek.conn``.
EventType = Annotated[
    str,
    StringConstraints(pattern=r"^[a-z0-9_]+(\.[a-z0-9_]+)*$", max_length=64),
]


def compute_event_id(node_id: str, source: str | EventSource, raw_event: Any) -> str:
    """Stable identifier for an event, used to deduplicate re-read log lines.

    The identifier is a hash of the collecting node, the sensor and the raw
    record's content (key order does not matter). Re-reading the same log line
    after a restart or a log rotation therefore yields the same ``event_id``.

    Known limitation: two byte-for-byte identical records from the same sensor
    on the same node collapse into one event. In practice Suricata records carry
    a timestamp and ``flow_id`` and Zeek records a timestamp and ``uid``, so
    real collisions mean genuinely duplicated lines.
    """
    source_value = source.value if isinstance(source, EventSource) else source
    return stable_hash("event", node_id, source_value, raw_event)


class SecurityEvent(BaseModel):
    """A normalised security event observed locally by one fog node.

    Network fields and ``severity`` are ``None`` when the sensor did not
    report them; they are never filled with guessed values. Only Suricata
    alerts carry a sensor severity (see ``fog_agent.normalization``).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: HexDigest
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
    raw_event: dict[str, JsonValue]

    @model_validator(mode="before")
    @classmethod
    def _fill_event_id(cls, data: Any) -> Any:
        """Derive ``event_id`` from the content when the caller did not supply one."""
        if isinstance(data, dict) and not data.get("event_id"):
            try:
                event_id = compute_event_id(data["node_id"], data["source"], data["raw_event"])
            except KeyError:
                # A required field is missing; let normal validation report it.
                return data
            data = {**data, "event_id": event_id}
        return data
