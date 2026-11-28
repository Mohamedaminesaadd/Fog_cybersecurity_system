"""Normalisation of Suricata and Zeek records into :class:`SecurityEvent`.

The mapping from sensor fields to normalised fields is explicit (the
``*_MAPPING`` constants below) and documented in ``docs/normalization.md``.
The rules:

1. **Nothing is invented.** A field the sensor did not report (missing key or
   Zeek's unset ``-``) stays ``None``. Timestamps are never replaced by the
   time of reading, and severity is only set where the sensor provides one
   (Suricata ``alert.severity``).
2. **Strict types.** Addresses must be strings that parse as IPv4/IPv6, ports
   must be integers in 0-65535, timestamps must carry a timezone (or be Zeek
   epoch seconds, which are UTC). A record with an invalid value is rejected
   as a whole, never partially mapped.
3. **Consistent endpoints.** Each port comes from the same endpoint as its
   address (``src_ip``/``src_port``, ``id.orig_h``/``id.orig_p``). A port
   without its address is rejected. A Zeek notice whose ``src``/``dst``
   disagree with its connection tuple is rejected rather than mixed.
4. **Raw events are preserved.** ``raw_event`` is the sensor's record exactly
   as collected (for Zeek: the row keyed by Zeek's own column names, i.e. what
   Zeek's JSON writer would emit).
5. **Stable identifiers.** ``event_id`` hashes the node, the sensor and the
   raw record (see :func:`fog_agent.models.events.compute_event_id`), so the
   same record re-read after a restart or rotation gets the same identifier,
   and storage can drop it as a duplicate.
"""

from __future__ import annotations

import logging
import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address, ip_address
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final

from pydantic import TypeAdapter, ValidationError

from fog_agent.collectors.base import SourceRecord
from fog_agent.models.common import NodeId, Severity
from fog_agent.models.events import EventSource, SecurityEvent

if TYPE_CHECKING:
    from fog_agent.config.settings import Settings

logger = logging.getLogger(__name__)

IPAddress = IPv4Address | IPv6Address

#: Rejections logged at WARNING per normaliser; later ones go to DEBUG.
MAX_LOGGED_REJECTIONS = 20

_SURICATA_EVENT_TYPE = re.compile(r"^[a-z0-9_]{1,55}$")
_NODE_ID = TypeAdapter(NodeId)


class NormalizationError(ValueError):
    """A record that cannot be turned into a valid SecurityEvent."""


@dataclass(frozen=True, slots=True)
class FieldMapping:
    """Names of the sensor fields that feed the normalised fields (``None``: not available)."""

    timestamp: str
    source_ip: str | None
    source_port: str | None
    destination_ip: str | None
    destination_port: str | None
    protocol: str | None


# --- Explicit source mappings -------------------------------------------------

#: EVE top-level fields, common to every Suricata event type.
SURICATA_MAPPING: Final = FieldMapping(
    timestamp="timestamp",
    source_ip="src_ip",
    source_port="src_port",
    destination_ip="dest_ip",
    destination_port="dest_port",
    protocol="proto",
)

#: Suricata ``alert.severity`` (classification priority, 1 = most severe).
#: Any other value leaves severity unset.
SURICATA_ALERT_SEVERITY: Final[Mapping[int, Severity]] = MappingProxyType(
    {1: Severity.HIGH, 2: Severity.MEDIUM, 3: Severity.LOW, 4: Severity.INFO}
)

_ZEEK_CONNECTION_TUPLE = {
    "timestamp": "ts",
    "source_ip": "id.orig_h",
    "source_port": "id.orig_p",
    "destination_ip": "id.resp_h",
    "destination_port": "id.resp_p",
}

#: Supported Zeek logs. Originator = source, responder = destination.
ZEEK_MAPPINGS: Final[Mapping[str, FieldMapping]] = MappingProxyType(
    {
        "conn": FieldMapping(**_ZEEK_CONNECTION_TUPLE, protocol="proto"),
        "dns": FieldMapping(**_ZEEK_CONNECTION_TUPLE, protocol="proto"),
        "notice": FieldMapping(**_ZEEK_CONNECTION_TUPLE, protocol="proto"),
        "weird": FieldMapping(**_ZEEK_CONNECTION_TUPLE, protocol=None),  # weird.log has no proto column
    }
)

#: notice.log actor/target addresses, used when the notice is not tied to a
#: connection. Its ``p`` port is not mapped: Zeek does not define its direction.
ZEEK_NOTICE_ADDRESSES: Final = {"source_ip": "src", "destination_ip": "dst"}


# --- Field extraction ---------------------------------------------------------


def parse_timestamp(value: Any, field_name: str, *, allow_epoch: bool) -> datetime:
    """Parse a sensor timestamp into an aware UTC datetime.

    Accepts ISO 8601 text with a timezone (``+0000``, ``+01:00``, ``Z``) and,
    when ``allow_epoch`` is set, Unix epoch seconds (Zeek's ``ts``, which is UTC).
    """
    if value is None:
        raise NormalizationError(f"{field_name}: missing timestamp")
    if isinstance(value, bool):
        raise NormalizationError(f"{field_name}: expected a timestamp, found bool")
    if isinstance(value, int | float):
        if not allow_epoch:
            raise NormalizationError(f"{field_name}: expected an ISO 8601 timestamp, found a number")
        if not math.isfinite(value):
            raise NormalizationError(f"{field_name}: {value!r} is not a valid timestamp")
        try:
            return datetime.fromtimestamp(value, UTC)
        except (OverflowError, OSError, ValueError):
            raise NormalizationError(f"{field_name}: {value!r} is out of range") from None
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            raise NormalizationError(f"{field_name}: {value[:40]!r} is not an ISO 8601 timestamp") from None
        if parsed.tzinfo is None:
            raise NormalizationError(f"{field_name}: {value[:40]!r} has no timezone")
        return parsed.astimezone(UTC)
    raise NormalizationError(f"{field_name}: expected a timestamp, found {type(value).__name__}")


def _ip(data: Mapping[str, Any], field_name: str | None) -> IPAddress | None:
    value = data.get(field_name) if field_name else None
    if value is None:
        return None
    if not isinstance(value, str):
        raise NormalizationError(f"{field_name}: expected an IP address string, found {type(value).__name__}")
    try:
        return ip_address(value)
    except ValueError:
        raise NormalizationError(f"{field_name}: {value[:64]!r} is not a valid IP address") from None


def _port(data: Mapping[str, Any], field_name: str | None) -> int | None:
    value = data.get(field_name) if field_name else None
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise NormalizationError(f"{field_name}: expected an integer port, found {type(value).__name__}")
    if not 0 <= value <= 65535:
        raise NormalizationError(f"{field_name}: port {value} is out of range 0-65535")
    return value


def _protocol(data: Mapping[str, Any], field_name: str | None) -> str | None:
    value = data.get(field_name) if field_name else None
    if value is None:
        return None
    if not isinstance(value, str):
        raise NormalizationError(f"{field_name}: expected a protocol name, found {type(value).__name__}")
    return value  # lower-cased and validated by SecurityEvent


def _endpoints(data: Mapping[str, Any], mapping: FieldMapping) -> dict[str, Any]:
    endpoints = {
        "source_ip": _ip(data, mapping.source_ip),
        "source_port": _port(data, mapping.source_port),
        "destination_ip": _ip(data, mapping.destination_ip),
        "destination_port": _port(data, mapping.destination_port),
    }
    for side in ("source", "destination"):
        if endpoints[f"{side}_port"] is not None and endpoints[f"{side}_ip"] is None:
            port_field = getattr(mapping, f"{side}_port")
            ip_field = getattr(mapping, f"{side}_ip")
            raise NormalizationError(f"{port_field} is set but {ip_field} is not: inconsistent endpoint")
    return endpoints


def _apply_notice_addresses(row: Mapping[str, Any], endpoints: dict[str, Any]) -> None:
    for key, field_name in ZEEK_NOTICE_ADDRESSES.items():
        actor = _ip(row, field_name)
        if actor is None:
            continue
        if endpoints[key] is None:
            endpoints[key] = actor
        elif endpoints[key] != actor:
            raise NormalizationError(
                f"notice {field_name} {actor} disagrees with its connection tuple ({endpoints[key]})"
            )


def _suricata_severity(event: Mapping[str, Any]) -> Severity | None:
    alert = event.get("alert")
    if not isinstance(alert, Mapping):
        return None
    value = alert.get("severity")
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return SURICATA_ALERT_SEVERITY.get(value)


def _build(node_id: str, source: EventSource, event_type: str, raw: Mapping[str, Any], **fields: Any) -> SecurityEvent:
    try:
        return SecurityEvent(node_id=node_id, source=source, event_type=event_type, raw_event=dict(raw), **fields)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}" for error in exc.errors()[:3]
        )
        raise NormalizationError(problems) from None


# --- Public API -------------------------------------------------------------------


def normalize_suricata(event: Mapping[str, Any], node_id: str) -> SecurityEvent:
    """Normalise one Suricata EVE object (any event type)."""
    event_type = event.get("event_type")
    if not isinstance(event_type, str) or not _SURICATA_EVENT_TYPE.match(event_type):
        raise NormalizationError(f"event_type: missing or invalid ({str(event_type)[:40]!r})")
    mapping = SURICATA_MAPPING
    return _build(
        node_id,
        EventSource.SURICATA,
        f"suricata.{event_type}",
        event,
        timestamp=parse_timestamp(event.get(mapping.timestamp), mapping.timestamp, allow_epoch=False),
        protocol=_protocol(event, mapping.protocol),
        severity=_suricata_severity(event) if event_type == "alert" else None,
        **_endpoints(event, mapping),
    )


def normalize_zeek(log_type: str, row: Mapping[str, Any], node_id: str) -> SecurityEvent:
    """Normalise one Zeek row from a supported log (``conn``, ``dns``, ``notice``, ``weird``)."""
    mapping = ZEEK_MAPPINGS.get(log_type)
    if mapping is None:
        raise NormalizationError(f"no mapping defined for Zeek log {log_type[:40]!r}")
    endpoints = _endpoints(row, mapping)
    if log_type == "notice":
        _apply_notice_addresses(row, endpoints)
    return _build(
        node_id,
        EventSource.ZEEK,
        f"zeek.{log_type}",
        row,
        timestamp=parse_timestamp(row.get(mapping.timestamp), mapping.timestamp, allow_epoch=True),
        protocol=_protocol(row, mapping.protocol),
        severity=None,  # Zeek logs carry no severity
        **endpoints,
    )


@dataclass(frozen=True, slots=True)
class RejectedRecord:
    record: SourceRecord
    reason: str


@dataclass(frozen=True, slots=True)
class NormalizationResult:
    events: list[SecurityEvent]
    rejected: list[RejectedRecord]


@dataclass(frozen=True, slots=True)
class NormalizerStats:
    normalized: int
    rejected: int


class EventNormalizer:
    """Turns collector records into SecurityEvents for one node."""

    def __init__(self, node_id: str) -> None:
        try:
            self.node_id: str = _NODE_ID.validate_python(node_id)
        except ValidationError:
            raise ValueError(f"invalid node id {node_id!r}") from None
        self._normalized = 0
        self._rejected = 0

    @classmethod
    def from_settings(cls, settings: Settings) -> EventNormalizer:
        return cls(settings.node_id)

    def normalize(self, record: SourceRecord) -> SecurityEvent:
        """Normalise one record. Raises :class:`NormalizationError` if it is invalid."""
        if record.source is EventSource.SURICATA:
            if record.data.get("event_type") != record.log_type:
                raise NormalizationError(
                    f"record log_type {record.log_type!r} does not match its event_type "
                    f"{str(record.data.get('event_type'))[:40]!r}"
                )
            return normalize_suricata(record.data, self.node_id)
        if record.source is EventSource.ZEEK:
            return normalize_zeek(record.log_type, record.data, self.node_id)
        raise NormalizationError(f"unsupported source {record.source!r}")

    def normalize_batch(self, records: Iterable[SourceRecord]) -> NormalizationResult:
        """Normalise many records; invalid ones are counted, logged and returned as rejected."""
        events: list[SecurityEvent] = []
        rejected: list[RejectedRecord] = []
        for record in records:
            try:
                events.append(self.normalize(record))
            except NormalizationError as exc:
                rejected.append(self._reject(record, str(exc)))
            except Exception:  # noqa: BLE001 - one bad record must never stop the pipeline
                rejected.append(self._reject(record, "unexpected normalisation error", exc_info=True))
        self._normalized += len(events)
        return NormalizationResult(events, rejected)

    @property
    def stats(self) -> NormalizerStats:
        return NormalizerStats(normalized=self._normalized, rejected=self._rejected)

    def _reject(self, record: SourceRecord, reason: str, *, exc_info: bool = False) -> RejectedRecord:
        self._rejected += 1
        extra = {
            "event": "normalizer.rejected",
            "source": record.source.value,
            "log_type": record.log_type,
            "path": record.path,
            "offset": record.offset,
            "reason": reason,
        }
        level = logging.WARNING if self._rejected <= MAX_LOGGED_REJECTIONS else logging.DEBUG
        logger.log(level, "rejecting record that cannot be normalised", extra=extra, exc_info=exc_info)
        if self._rejected == MAX_LOGGED_REJECTIONS:
            logger.warning(
                "further rejected records are only counted and logged at DEBUG level",
                extra={"event": "normalizer.rejections_suppressed"},
            )
        return RejectedRecord(record, reason)
