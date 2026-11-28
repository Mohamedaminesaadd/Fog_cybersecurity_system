"""Heuristic detection rules and their configuration.

These rules are simple, explainable heuristics over normalised events. They
are a first line of local triage for a fog node, **not a complete intrusion
detection system**: they will miss attacks that stay under their thresholds
and will flag some benign activity. Every alert they raise is worded as an
observation, never as a confirmed attack.

All windows use *event time* (the sensors' timestamps), not the time events
are processed, so replaying logs gives the same result.

Rules
-----
``repeated_connections``
    Many distinct connections from one source to the same service
    (destination address, port, protocol) within a window: consistent with
    password guessing or service probing.
``suspicious_dns``
    Per client: queries for unusually long or high-entropy names, a burst of
    NXDOMAIN answers, or many distinct subdomains of one parent domain:
    consistent with DNS tunnelling or domain generation algorithms.
``suricata_high_severity``
    Suricata alerts at or above a configured severity, aggregated per source
    and signature.
``unusual_traffic``
    Per source: many destination ports on one host (vertical scan), failed
    connections to many hosts (horizontal scan), or a burst of protocol
    anomalies (Zeek ``weird``, Suricata ``anomaly``).

The same connection or DNS transaction is often reported by both Suricata
and Zeek; windows count it once (keyed by connection tuple or DNS
transaction), so running both sensors does not double the counts.
"""

from __future__ import annotations

import math
from abc import ABC, abstractmethod
from collections import Counter, OrderedDict, deque
from collections.abc import Callable, Hashable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Annotated, Any, ClassVar, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field, IPvAnyNetwork, field_validator, model_validator

from fog_agent.models.alerts import MAX_EVENT_REFERENCES, AlertCategory
from fog_agent.models.common import Severity
from fog_agent.models.events import SecurityEvent

IPAddress = IPv4Address | IPv6Address

Seconds = Annotated[float, Field(gt=0, le=86_400)]
Cooldown = Annotated[float, Field(ge=0, le=86_400)]
Count = Annotated[int, Field(ge=1, le=1_000_000)]
Ratio = Annotated[float, Field(ge=0.0, le=1.0)]

#: Connection records. The same connection appears in both; it is counted once.
CONNECTION_EVENTS = frozenset({"zeek.conn", "suricata.flow"})
DNS_EVENTS = frozenset({"zeek.dns", "suricata.dns"})
ANOMALY_EVENTS = frozenset({"zeek.weird", "suricata.anomaly"})
#: Zeek connection states where no session was established (Zeek conn.log documentation).
FAILED_ZEEK_STATES = frozenset({"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"})
#: Number of sample values (e.g. DNS names) kept in alert evidence.
EVIDENCE_SAMPLES = 5


# --- Configuration ------------------------------------------------------------------


class _Config(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class RepeatedConnectionsConfig(_Config):
    enabled: bool = True
    window_seconds: Seconds = 60.0
    cooldown_seconds: Cooldown = 300.0
    #: Distinct connections from one source to one service that trigger the rule.
    threshold: Annotated[int, Field(ge=2, le=1_000_000)] = 20
    #: Share of attempts without an established session that raises confidence.
    failed_ratio_for_boost: Ratio = 0.5


class SuspiciousDnsConfig(_Config):
    enabled: bool = True
    window_seconds: Seconds = 300.0
    cooldown_seconds: Cooldown = 600.0
    #: Query names longer than this are suspicious (DNS allows 253).
    max_query_length: Count = 100
    #: Labels longer than this are suspicious (DNS allows 63).
    max_label_length: Count = 50
    #: Shannon entropy (bits per character) of the longest label that is suspicious...
    #: 4.0 separates random 16+ character labels (>= 4.0) from long ordinary ones
    #: such as "mailserverbackup01" (3.84) in our calibration samples; 3.8 did not.
    entropy_threshold: Annotated[float, Field(gt=0, le=8)] = 4.0
    #: ...for labels at least this long (short labels have naturally low entropy).
    entropy_min_label_length: Count = 16
    #: Distinct suspicious names from one client that trigger the rule.
    suspicious_query_threshold: Count = 3
    #: Distinct NXDOMAIN answers to one client that trigger the rule.
    nxdomain_threshold: Count = 10
    #: Distinct names under one parent domain from one client that trigger the rule.
    unique_subdomain_threshold: Count = 30
    #: Domain suffixes never considered suspicious (long reverse-DNS names).
    ignored_suffixes: tuple[str, ...] = ("in-addr.arpa", "ip6.arpa")

    @field_validator("ignored_suffixes")
    @classmethod
    def _normalise_suffixes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(suffix.strip().strip(".").lower() for suffix in value if suffix.strip())


class SuricataAlertsConfig(_Config):
    enabled: bool = True
    window_seconds: Seconds = 300.0
    cooldown_seconds: Cooldown = 300.0
    #: Lowest normalised Suricata severity that raises an alert.
    min_severity: Severity = Severity.HIGH
    #: Hits of the same signature from one source that make the alert a local detection.
    repeat_threshold: Count = 3


class UnusualTrafficConfig(_Config):
    enabled: bool = True
    window_seconds: Seconds = 60.0
    cooldown_seconds: Cooldown = 300.0
    #: Distinct destination ports on one host (vertical scan).
    distinct_ports_threshold: Annotated[int, Field(ge=2, le=65_536)] = 15
    #: Distinct hosts with failed connections from one source (horizontal scan).
    failed_hosts_threshold: Annotated[int, Field(ge=2, le=1_000_000)] = 20
    #: Protocol anomalies (Zeek weird, Suricata anomaly) from one source.
    anomaly_threshold: Count = 20
    #: Anomaly names ignored: bad checksums are usually caused by NIC offloading
    #: on the monitoring host itself, not by the traffic.
    ignored_anomalies: tuple[str, ...] = (
        "bad_IP_checksum",
        "bad_TCP_checksum",
        "bad_UDP_checksum",
        "bad_ICMP_checksum",
    )


class CorrelationConfig(_Config):
    #: Findings for the same source within this time are correlated.
    window_seconds: Seconds = 600.0
    #: Confidence added per independent corroborating indicator.
    boost_per_corroboration: Ratio = 0.15
    max_confidence: Ratio = 0.95
    #: Confidence at which an alert is a local detection rather than an observation.
    local_detection_confidence: Ratio = 0.7


class DetectionConfig(_Config):
    """All detection settings. Every field can be set from the environment,
    e.g. ``DETECTION__REPEATED_CONNECTIONS__THRESHOLD=30``."""

    repeated_connections: RepeatedConnectionsConfig = Field(default_factory=RepeatedConnectionsConfig)
    suspicious_dns: SuspiciousDnsConfig = Field(default_factory=SuspiciousDnsConfig)
    suricata_alerts: SuricataAlertsConfig = Field(default_factory=SuricataAlertsConfig)
    unusual_traffic: UnusualTrafficConfig = Field(default_factory=UnusualTrafficConfig)
    correlation: CorrelationConfig = Field(default_factory=CorrelationConfig)
    #: Source networks never alerted on (e.g. a vulnerability scanner you run).
    #: Activity from these addresses is invisible to the rules.
    allowlist: tuple[IPvAnyNetwork, ...] = ()
    #: Most sources (or source/target pairs) tracked per rule; the least recently
    #: seen are forgotten first, so spoofed-address floods cannot exhaust memory.
    max_tracked_keys: Annotated[int, Field(ge=100, le=10_000_000)] = 10_000
    #: Most events kept in one sliding window.
    max_window_entries: Annotated[int, Field(ge=10, le=1_000_000)] = 5_000

    @model_validator(mode="after")
    def _windows_fit_thresholds(self) -> DetectionConfig:
        thresholds = {
            "repeated_connections.threshold": self.repeated_connections.threshold,
            "suspicious_dns.suspicious_query_threshold": self.suspicious_dns.suspicious_query_threshold,
            "suspicious_dns.nxdomain_threshold": self.suspicious_dns.nxdomain_threshold,
            "suspicious_dns.unique_subdomain_threshold": self.suspicious_dns.unique_subdomain_threshold,
            "suricata_alerts.repeat_threshold": self.suricata_alerts.repeat_threshold,
            "unusual_traffic.distinct_ports_threshold": self.unusual_traffic.distinct_ports_threshold,
            "unusual_traffic.failed_hosts_threshold": self.unusual_traffic.failed_hosts_threshold,
            "unusual_traffic.anomaly_threshold": self.unusual_traffic.anomaly_threshold,
        }
        too_large = [name for name, value in thresholds.items() if value > self.max_window_entries]
        if too_large:
            raise ValueError(f"thresholds exceed max_window_entries ({self.max_window_entries}): {too_large}")
        return self


# --- Building blocks ----------------------------------------------------------------


def shannon_entropy(text: str) -> float:
    """Shannon entropy of ``text`` in bits per character (0 for empty text)."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in counts.values())


@dataclass(slots=True)
class _Entry:
    ts: float
    key: Hashable
    ref: str


class SlidingWindow:
    """Event-time window of keyed entries with incremental per-key counts.

    An entry stays in the window while ``latest - entry.ts <= seconds``, where
    ``latest`` is the newest timestamp added. Entries older than the window
    when they arrive are refused. ``distinct`` counts distinct keys, so the
    same connection reported by two sensors is counted once.
    """

    __slots__ = ("seconds", "max_entries", "latest", "_entries", "_counts")

    def __init__(self, seconds: float, max_entries: int) -> None:
        self.seconds = seconds
        self.max_entries = max_entries
        self.latest = float("-inf")
        self._entries: deque[_Entry] = deque()
        self._counts: Counter[Hashable] = Counter()

    def add(self, ts: float, key: Hashable, ref: str) -> bool:
        if ts < self.latest - self.seconds:
            return False  # arrived after its window had passed
        self.latest = max(self.latest, ts)
        self._entries.append(_Entry(ts, key, ref))
        self._counts[key] += 1
        self._prune()
        return True

    def _prune(self) -> None:
        cutoff = self.latest - self.seconds
        while self._entries and (self._entries[0].ts < cutoff or len(self._entries) > self.max_entries):
            self._drop(self._entries.popleft())

    def _drop(self, entry: _Entry) -> None:
        self._counts[entry.key] -= 1
        if self._counts[entry.key] <= 0:
            del self._counts[entry.key]

    def __len__(self) -> int:
        return len(self._entries)

    @property
    def distinct(self) -> int:
        return len(self._counts)

    def count(self, key: Hashable) -> int:
        return self._counts.get(key, 0)

    def keys(self) -> list[Hashable]:
        return list(self._counts)

    @property
    def first_ts(self) -> float:
        """Oldest entry still in the window (exact when events arrive in time order)."""
        return self._entries[0].ts

    @property
    def last_ts(self) -> float:
        return self.latest

    def refs(self, limit: int = MAX_EVENT_REFERENCES) -> list[str]:
        """Most recent distinct event references, oldest first."""
        seen: dict[str, None] = {}
        for entry in reversed(self._entries):
            seen.setdefault(entry.ref)
            if len(seen) >= limit:
                break
        return list(reversed(seen))


K = TypeVar("K", bound=Hashable)
V = TypeVar("V")


class BoundedMap(Generic[K, V]):
    """Mapping that forgets its least recently used keys beyond ``max_size``."""

    __slots__ = ("max_size", "_data")

    def __init__(self, max_size: int) -> None:
        self.max_size = max_size
        self._data: OrderedDict[K, V] = OrderedDict()

    def get(self, key: K) -> V | None:
        value = self._data.get(key)
        if value is not None:
            self._data.move_to_end(key)
        return value

    def setdefault(self, key: K, factory: Callable[[], V]) -> V:
        value = self.get(key)
        if value is None:
            value = self._data[key] = factory()
            if len(self._data) > self.max_size:
                self._data.popitem(last=False)
        return value

    def __setitem__(self, key: K, value: V) -> None:
        self._data[key] = value
        self._data.move_to_end(key)
        if len(self._data) > self.max_size:
            self._data.popitem(last=False)

    def __len__(self) -> int:
        return len(self._data)


@dataclass(slots=True)
class Finding:
    """What a rule reports when its condition holds. The detector turns it into an Alert."""

    rule_id: str
    category: AlertCategory
    severity: Severity
    #: The source IP the evidence is aggregated on.
    subject: IPAddress
    title: str
    description: str
    confidence: float
    first_seen: datetime
    last_seen: datetime
    #: Event time of the event that completed the condition.
    trigger_time: datetime
    event_ids: list[str]
    evidence: dict[str, Any] = field(default_factory=dict)
    destination_ip: IPAddress | None = None
    destination_port: int | None = None
    protocol: str | None = None


def _time_span(*windows: SlidingWindow | None) -> tuple[datetime, datetime]:
    active = [w for w in windows if w is not None and len(w)]
    first = min(w.first_ts for w in active)
    last = max(w.last_ts for w in active)
    return datetime.fromtimestamp(first, UTC), datetime.fromtimestamp(last, UTC)


def _refs(*windows: SlidingWindow | None) -> list[str]:
    merged: dict[str, None] = {}
    for window in windows:
        if window is not None:
            for ref in window.refs():
                merged.setdefault(ref)
    return list(merged)[-MAX_EVENT_REFERENCES:]


class DetectionRule(ABC):
    """Base class: one heuristic that watches events and reports findings."""

    rule_id: ClassVar[str]
    category: ClassVar[AlertCategory]

    def __init__(self, config: Any, detection: DetectionConfig) -> None:
        self.config = config
        self._allowlist = detection.allowlist
        self._max_keys = detection.max_tracked_keys
        self._max_entries = detection.max_window_entries
        self.allowlisted_events = 0

    @property
    def cooldown_seconds(self) -> float:
        return float(self.config.cooldown_seconds)

    @abstractmethod
    def observe(self, event: SecurityEvent) -> Finding | None:
        """Account for ``event``; return a finding if the rule's condition now holds."""

    def _windows(self) -> BoundedMap[Any, SlidingWindow]:
        return BoundedMap(self._max_keys)

    def _new_window(self) -> SlidingWindow:
        return SlidingWindow(self.config.window_seconds, self._max_entries)

    def _is_allowlisted(self, address: IPAddress) -> bool:
        if any(address in network for network in self._allowlist):
            self.allowlisted_events += 1
            return True
        return False


def _connection_failed(event: SecurityEvent) -> bool:
    """True if the connection never got a reply / established session (sensor-reported)."""
    raw = event.raw_event
    if event.event_type == "zeek.conn":
        return raw.get("conn_state") in FAILED_ZEEK_STATES
    flow = raw.get("flow")
    return isinstance(flow, dict) and flow.get("pkts_toclient") == 0


def _connection_key(event: SecurityEvent) -> tuple[Any, ...]:
    return (event.source_ip, event.source_port, event.destination_ip, event.destination_port, event.protocol)


# --- Rules --------------------------------------------------------------------------


class RepeatedConnectionsRule(DetectionRule):
    rule_id = "repeated_connections"
    category = AlertCategory.REPEATED_CONNECTIONS
    config: RepeatedConnectionsConfig

    def __init__(self, config: RepeatedConnectionsConfig, detection: DetectionConfig) -> None:
        super().__init__(config, detection)
        self._attempts: BoundedMap[Any, SlidingWindow] = self._windows()
        self._failed: BoundedMap[Any, SlidingWindow] = self._windows()

    def observe(self, event: SecurityEvent) -> Finding | None:
        if event.event_type not in CONNECTION_EVENTS:
            return None
        src, dst, port = event.source_ip, event.destination_ip, event.destination_port
        if src is None or dst is None or port is None or self._is_allowlisted(src):
            return None

        service = (src, dst, port, event.protocol)
        ts, key = event.timestamp.timestamp(), _connection_key(event)
        attempts = self._attempts.setdefault(service, self._new_window)
        if not attempts.add(ts, key, event.event_id):
            return None
        failed = self._failed.get(service)
        if _connection_failed(event):
            failed = self._failed.setdefault(service, self._new_window)
            failed.add(ts, key, event.event_id)

        count = attempts.distinct
        if count < self.config.threshold:
            return None
        failed_count = min(failed.distinct, count) if failed is not None else 0
        mostly_failed = failed_count / count >= self.config.failed_ratio_for_boost
        first, last = _time_span(attempts)
        proto = event.protocol or "?"
        return Finding(
            rule_id=self.rule_id,
            category=self.category,
            severity=Severity.MEDIUM,
            subject=src,
            title=f"Repeated connection attempts from {src} to {dst} port {port}/{proto}",
            description=(
                f"{count} distinct connections from {src} to {dst}:{port}/{proto} within "
                f"{self.config.window_seconds:g} s ({failed_count} without an established session). "
                "This is consistent with password guessing or service probing, but a polling or "
                "misconfigured client can look the same. Heuristic observation, not a confirmed attack."
            ),
            confidence=0.5 + (0.2 if mostly_failed else 0.0),
            first_seen=first,
            last_seen=last,
            trigger_time=event.timestamp,
            event_ids=_refs(attempts),
            evidence={
                "attempts": count,
                "failed_attempts": failed_count,
                "threshold": self.config.threshold,
                "window_seconds": self.config.window_seconds,
            },
            destination_ip=dst,
            destination_port=port,
            protocol=event.protocol,
        )


@dataclass(frozen=True, slots=True)
class _DnsObservation:
    client: IPAddress
    name: str
    transaction: Any
    is_query: bool
    is_nxdomain: bool


def _dns_observation(event: SecurityEvent) -> _DnsObservation | None:
    """Extract the client, name and outcome of a DNS record (Zeek dns.log, Suricata EVE v2/v3)."""
    raw = event.raw_event
    if event.event_type == "zeek.dns":
        name, client = raw.get("query"), event.source_ip  # Zeek: originator is the client
        rcode = raw.get("rcode_name")
        return _make_dns(client, name, raw.get("trans_id"), True, rcode == "NXDOMAIN" or raw.get("rcode") == 3)

    dns = raw.get("dns")
    if not isinstance(dns, dict):
        return None
    name = dns.get("rrname")
    queries = dns.get("queries")
    if name is None and isinstance(queries, list) and queries and isinstance(queries[0], dict):
        name = queries[0].get("rrname")  # EVE v3
    kind = dns.get("type")
    if kind in ("query", "request"):
        client = event.source_ip
        is_query = True
    elif kind in ("answer", "response"):
        # The client is the endpoint that is not the DNS server port.
        if event.source_port == 53:
            client = event.destination_ip
        elif event.destination_port == 53:
            client = event.source_ip
        else:
            return None
        is_query = False
    else:
        return None
    return _make_dns(client, name, dns.get("id"), is_query, dns.get("rcode") == "NXDOMAIN")


def _make_dns(client: IPAddress | None, name: Any, txid: Any, is_query: bool, nx: bool) -> _DnsObservation | None:
    if client is None or not isinstance(name, str) or not name.strip("."):
        return None
    txid = txid if isinstance(txid, int) and not isinstance(txid, bool) else None
    return _DnsObservation(client, name.strip(".").lower(), txid, is_query, nx)


class SuspiciousDnsRule(DetectionRule):
    rule_id = "suspicious_dns"
    category = AlertCategory.SUSPICIOUS_DNS
    config: SuspiciousDnsConfig

    def __init__(self, config: SuspiciousDnsConfig, detection: DetectionConfig) -> None:
        super().__init__(config, detection)
        self._names: BoundedMap[Any, SlidingWindow] = self._windows()
        self._nxdomain: BoundedMap[Any, SlidingWindow] = self._windows()
        self._subdomains: BoundedMap[Any, SlidingWindow] = self._windows()

    def name_reason(self, name: str) -> str | None:
        """Why ``name`` looks like encoded data, or ``None`` if it does not."""
        labels = name.split(".")
        longest = max(labels, key=len)
        if len(name) > self.config.max_query_length:
            return "long_name"
        if len(longest) > self.config.max_label_length:
            return "long_label"
        if (
            len(longest) >= self.config.entropy_min_label_length
            and shannon_entropy(longest) >= self.config.entropy_threshold
        ):
            return "high_entropy_label"
        return None

    def observe(self, event: SecurityEvent) -> Finding | None:
        if event.event_type not in DNS_EVENTS:
            return None
        obs = _dns_observation(event)
        if obs is None or self._is_allowlisted(obs.client):
            return None
        if any(obs.name == s or obs.name.endswith("." + s) for s in self.config.ignored_suffixes):
            return None

        ts, key, client = event.timestamp.timestamp(), (obs.name, obs.transaction), obs.client
        if obs.is_query and self.name_reason(obs.name):
            self._names.setdefault(client, self._new_window).add(ts, key, event.event_id)
        if obs.is_nxdomain:
            self._nxdomain.setdefault(client, self._new_window).add(ts, key, event.event_id)
        labels = obs.name.split(".")
        parent = ".".join(labels[-2:]) if len(labels) > 2 else None
        if obs.is_query and parent:
            self._subdomains.setdefault((client, parent), self._new_window).add(ts, obs.name, event.event_id)

        names = self._names.get(client)
        nxdomain = self._nxdomain.get(client)
        subdomains = self._subdomains.get((client, parent)) if parent else None
        cfg = self.config
        indicators: dict[str, int] = {}
        if names is not None and names.distinct >= cfg.suspicious_query_threshold:
            indicators["suspicious_names"] = names.distinct
        if nxdomain is not None and nxdomain.distinct >= cfg.nxdomain_threshold:
            indicators["nxdomain_answers"] = nxdomain.distinct
        if subdomains is not None and subdomains.distinct >= cfg.unique_subdomain_threshold:
            indicators["unique_subdomains"] = subdomains.distinct
        if not indicators:
            return None

        used = [names if "suspicious_names" in indicators else None,
                nxdomain if "nxdomain_answers" in indicators else None,
                subdomains if "unique_subdomains" in indicators else None]
        first, last = _time_span(*used)
        samples = list(dict.fromkeys(n for n, _ in names.keys()))[-EVIDENCE_SAMPLES:] if names else []
        summary = ", ".join(f"{name.replace('_', ' ')}: {value}" for name, value in indicators.items())
        evidence: dict[str, Any] = {
            "indicators": indicators,
            "window_seconds": cfg.window_seconds,
            "sample_names": [name[:100] for name in samples],
        }
        if "unique_subdomains" in indicators:
            evidence["parent_domain"] = parent
        return Finding(
            rule_id=self.rule_id,
            category=self.category,
            severity=Severity.MEDIUM,
            subject=client,
            title=f"Suspicious DNS activity from {client}",
            description=(
                f"DNS indicators for {client} within {cfg.window_seconds:g} s: {summary}. "
                "This is consistent with DNS tunnelling or a domain generation algorithm, but CDNs, "
                "telemetry and anti-spam lookups can produce similar names. "
                "Heuristic observation, not a confirmed attack."
            ),
            confidence=min(0.45 + 0.15 * (len(indicators) - 1), 0.75),
            first_seen=first,
            last_seen=last,
            trigger_time=event.timestamp,
            event_ids=_refs(*used),
            evidence=evidence,
            protocol=event.protocol,
        )


class SuricataHighSeverityRule(DetectionRule):
    rule_id = "suricata_high_severity"
    category = AlertCategory.IDS_SIGNATURE
    config: SuricataAlertsConfig

    def __init__(self, config: SuricataAlertsConfig, detection: DetectionConfig) -> None:
        super().__init__(config, detection)
        self._hits: BoundedMap[Any, SlidingWindow] = self._windows()

    def observe(self, event: SecurityEvent) -> Finding | None:
        if event.event_type != "suricata.alert" or event.severity is None:
            return None  # severity None: Suricata gave no usable severity; nothing is assumed
        if event.severity.rank < self.config.min_severity.rank:
            return None
        src = event.source_ip
        if src is None or self._is_allowlisted(src):
            return None

        alert = event.raw_event.get("alert")
        alert = alert if isinstance(alert, dict) else {}
        signature_id = alert.get("signature_id")
        signature = str(alert.get("signature") or "unknown signature")[:120]
        hits = self._hits.setdefault(src, self._new_window)
        if not hits.add(event.timestamp.timestamp(), signature_id, event.event_id):
            return None
        same = hits.count(signature_id)
        repeated = same >= self.config.repeat_threshold
        first, last = _time_span(hits)
        return Finding(
            rule_id=self.rule_id,
            category=self.category,
            severity=event.severity,
            subject=src,
            title=f"High-severity Suricata alert from {src}: {signature}"[:200],
            description=(
                f"Suricata signature {signature_id} ({signature}) matched traffic from {src} "
                f"{same} time(s) within {self.config.window_seconds:g} s "
                f"({hits.distinct} distinct high-severity signature(s) from this source). "
                "A signature match is an observation and can be a false positive; it is not proof of compromise."
            ),
            confidence=0.7 if repeated else 0.55,
            first_seen=first,
            last_seen=last,
            trigger_time=event.timestamp,
            event_ids=_refs(hits),
            evidence={
                "signature_id": signature_id,
                "signature": signature,
                "hits_same_signature": same,
                "distinct_signatures": hits.distinct,
                "suricata_severity": alert.get("severity"),
                "window_seconds": self.config.window_seconds,
            },
            destination_ip=event.destination_ip,
            destination_port=event.destination_port,
            protocol=event.protocol,
        )


class UnusualTrafficRule(DetectionRule):
    rule_id = "unusual_traffic"
    category = AlertCategory.TRAFFIC_ANOMALY
    config: UnusualTrafficConfig

    def __init__(self, config: UnusualTrafficConfig, detection: DetectionConfig) -> None:
        super().__init__(config, detection)
        self._ports: BoundedMap[Any, SlidingWindow] = self._windows()  # (src, dst) -> ports
        self._failed_hosts: BoundedMap[Any, SlidingWindow] = self._windows()  # src -> hosts
        self._anomalies: BoundedMap[Any, SlidingWindow] = self._windows()  # src -> anomalies

    def observe(self, event: SecurityEvent) -> Finding | None:
        src = event.source_ip
        if src is None:
            return None
        ts = event.timestamp.timestamp()
        ports = None
        if event.event_type in CONNECTION_EVENTS:
            dst, port = event.destination_ip, event.destination_port
            if dst is None or port is None or self._is_allowlisted(src):
                return None
            ports = self._ports.setdefault((src, dst), self._new_window)
            ports.add(ts, (port, event.protocol), event.event_id)
            if _connection_failed(event):
                self._failed_hosts.setdefault(src, self._new_window).add(ts, dst, event.event_id)
        elif event.event_type in ANOMALY_EVENTS:
            if self._is_allowlisted(src):
                return None
            raw = event.raw_event
            anomaly = raw.get("anomaly")
            name = raw.get("name") if event.event_type == "zeek.weird" else (
                anomaly.get("event") if isinstance(anomaly, dict) else None
            )
            if name in self.config.ignored_anomalies:
                return None
            self._anomalies.setdefault(src, self._new_window).add(ts, event.event_id, event.event_id)
        else:
            return None

        cfg = self.config
        hosts = self._failed_hosts.get(src)
        anomalies = self._anomalies.get(src)
        indicators: dict[str, int] = {}
        if ports is not None and ports.distinct >= cfg.distinct_ports_threshold:
            indicators["distinct_ports_on_one_host"] = ports.distinct
        if hosts is not None and hosts.distinct >= cfg.failed_hosts_threshold:
            indicators["hosts_with_failed_connections"] = hosts.distinct
        if anomalies is not None and len(anomalies) >= cfg.anomaly_threshold:
            indicators["protocol_anomalies"] = len(anomalies)
        if not indicators:
            return None

        used = [ports if "distinct_ports_on_one_host" in indicators else None,
                hosts if "hosts_with_failed_connections" in indicators else None,
                anomalies if "protocol_anomalies" in indicators else None]
        first, last = _time_span(*used)
        scanning = "distinct_ports_on_one_host" in indicators or "hosts_with_failed_connections" in indicators
        summary = ", ".join(f"{name.replace('_', ' ')}: {value}" for name, value in indicators.items())
        return Finding(
            rule_id=self.rule_id,
            category=self.category,
            severity=Severity.MEDIUM if scanning else Severity.LOW,
            subject=src,
            title=f"Unusual traffic pattern from {src}",
            description=(
                f"Traffic from {src} within {cfg.window_seconds:g} s: {summary}. "
                "This is consistent with network scanning or malformed traffic, but inventory tools, "
                "load balancers and faulty devices can behave similarly. "
                "Heuristic observation, not a confirmed attack."
            ),
            confidence=min(0.5 + 0.15 * (len(indicators) - 1), 0.8),
            first_seen=first,
            last_seen=last,
            trigger_time=event.timestamp,
            event_ids=_refs(*used),
            evidence={"indicators": indicators, "window_seconds": cfg.window_seconds},
            destination_ip=event.destination_ip if "distinct_ports_on_one_host" in indicators else None,
        )
