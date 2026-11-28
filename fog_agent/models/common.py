"""Shared types and helpers used by every FogShield model.

Everything in this module is deliberately strict: alerts and votes arrive from
peer nodes over the network, so identifiers and timestamps are validated with
anchored patterns and explicit bounds rather than trusted as-is.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address
from typing import Annotated, Any

from pydantic import AfterValidator, AwareDatetime, BeforeValidator, Field, IPvAnyAddress, StringConstraints


def _strip_lower(value: Any) -> Any:
    return value.strip().lower() if isinstance(value, str) else value


def _require_address_text(value: Any) -> Any:
    # Pydantic's IPvAnyAddress would turn the integer 12345 into 0.0.48.57 (and
    # accept packed bytes): an address nobody reported. Only text is accepted.
    if not isinstance(value, str | IPv4Address | IPv6Address):
        raise ValueError(f"IP address must be a string, not {type(value).__name__}")
    return value


def _to_utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


#: Node identifier such as ``FOG-01``. Letters, digits, ``-`` and ``_`` only,
#: so it is safe to embed in log lines, file names and URLs.
NodeId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")]

#: Lower-case SHA-256 hex digest. Used for event, alert and vote identifiers.
HexDigest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]

#: Detection rule identifier such as ``repeated_connections`` or ``suricata.high_severity``.
RuleId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")]

#: Transport/network protocol name as reported by Suricata or Zeek, normalised to
#: lower case (``TCP`` -> ``tcp``). Kept as a free string because sensors report
#: values beyond tcp/udp/icmp (``ipv6-icmp``, ``sctp``, Zeek's 17-character
#: ``unknown_transport``...).
Protocol = Annotated[
    str,
    BeforeValidator(_strip_lower),
    StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$"),
]

#: IPv4 or IPv6 address, given as text (numbers and bytes are refused).
IPAddress = Annotated[IPvAnyAddress, BeforeValidator(_require_address_text)]

#: TCP/UDP port. ICMP type/code values reported in port fields also fit this range.
#: Strict: ``True``, ``"80"`` and ``80.0`` are refused rather than coerced.
Port = Annotated[int, Field(ge=0, le=65535, strict=True)]

#: Timezone-aware timestamp, normalised to UTC. Naive datetimes are rejected,
#: because guessing a timezone silently corrupts cross-node correlation.
UtcDatetime = Annotated[AwareDatetime, AfterValidator(_to_utc)]


class Severity(StrEnum):
    """Severity scale shared by events and alerts, ordered from least to most severe."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Numeric order (``INFO`` = 0 ... ``CRITICAL`` = 4) for threshold comparisons."""
        return list(type(self)).index(self)


def utc_now() -> datetime:
    """Current time as a timezone-aware UTC datetime."""
    return datetime.now(UTC)


def canonical_json(value: Any) -> str:
    """Deterministic JSON encoding: sorted keys, no insignificant whitespace.

    Two dicts with the same content but different key order encode identically,
    which is what makes the identifiers below stable.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def stable_hash(*parts: Any) -> str:
    """SHA-256 hex digest of the canonical JSON encoding of ``parts``.

    Parts are hashed as a JSON array, so ``("ab", "c")`` and ``("a", "bc")``
    cannot collide the way naive string concatenation would.
    """
    return hashlib.sha256(canonical_json(list(parts)).encode("utf-8")).hexdigest()
