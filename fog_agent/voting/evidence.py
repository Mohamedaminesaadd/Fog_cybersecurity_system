"""How a node decides its vote on a peer's alert: :class:`LocalEvidenceEvaluator`.

The evaluator compares the alert with what *this* node recorded itself: its own
alerts and its own Suricata/Zeek events about the alert's source address, over
the alert's evidence span widened by ``window_seconds`` on both sides (event
time on both sides). It reads events with the same helpers as the detection
rules (``fog_agent.detection.rules``), so a vote and a local detection never
interpret a record differently.

Indicators
----------
An *indicator* is one kind of suspicious local observation about the source.
Indicators are **relevant** when they describe the kind of activity the alert
reports (its category), and **supporting** otherwise:

=====================  ===========================================================
Alert category         Relevant indicators (this node's own events)
=====================  ===========================================================
repeated_connections   failed connections from the source to the alert's service
                       (destination port and protocol), on any local host
traffic_anomaly        ports with failed connections on one local host; local hosts
                       with failed connections; protocol anomalies other than the
                       ignored ones (checksums). Only the kinds the alert claims
                       (``evidence.indicators``) when it names them
suspicious_dns         suspicious query names (same test as the suspicious_dns rule);
                       NXDOMAIN answers; many names under one parent domain
ids_signature          Suricata alerts with the alert's signature id; other Suricata
                       alerts at or above ``suricata_alerts.min_severity``
other                  none
=====================  ===========================================================

Supporting indicators, for any category: Zeek notices about the source,
Suricata alerts of at least medium severity (not for ``ids_signature``, whose
own input they are), and this node's alerts on the source of another category.
They follow the local detector's notion of independent corroboration
(docs/detection.md, "Correlation"), but never confirm on their own: a different
kind of activity does not show that the reported one happened.

Event volume is never an indicator: thousands of ordinary connections from a
source are no evidence of an attack.

Decision
--------
1. the alert names no source address: ``abstain``;
2. the source is in this node's allowlist: ``reject`` (project policy);
3. the alert's own evidence consists only of what this project documents as
   false positives (reverse-DNS names): ``reject``;
4. this node raised an alert of its own on the source, of the same category,
   overlapping the window: ``confirm``;
5. at least ``indicators_to_confirm`` (2) indicator kinds, at least one of them
   relevant: ``confirm``;
6. anything else (no traffic, ordinary traffic, one indicator, or only
   unrelated ones): ``abstain``. Seeing nothing suspicious is never a reason to
   reject: nodes watch different networks and an attacker may target only one.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Any

from fog_agent.detection.rules import (
    ANOMALY_EVENTS,
    CONNECTION_EVENTS,
    EVIDENCE_SAMPLES,
    DetectionConfig,
    SuspiciousDnsRule,
    _connection_failed,
    _connection_key,
    _dns_observation,
)
from fog_agent.models.alerts import Alert, AlertCategory
from fog_agent.models.common import Severity
from fog_agent.models.events import SecurityEvent
from fog_agent.models.votes import MAX_EVIDENCE_REFERENCES, VoteDecision, VoteEvidence
from fog_agent.storage import AlertRepository, Database, EventRepository

IPAddress = IPv4Address | IPv6Address

#: Most own alerts on the source looked at per vote.
MAX_LOCAL_ALERTS = 100
#: ``VoteEvidence.summary`` limit.
MAX_SUMMARY = 500
#: Lowest Suricata severity that counts as a supporting indicator (``low`` is mostly informational).
SUPPORTING_SURICATA_SEVERITY = Severity.MEDIUM
#: ``unusual_traffic`` evidence keys and the local indicators that check each claim.
_ANOMALY_CLAIMS: Mapping[str, str] = {
    "distinct_ports_on_one_host": "failed_ports_on_one_host",
    "hosts_with_failed_connections": "hosts_with_failed_connections",
    "protocol_anomalies": "protocol_anomalies",
}


@dataclass(frozen=True, slots=True)
class EvidenceThresholds:
    """Least local evidence that makes one indicator. Defaults are not tuned on real traffic.

    They are below the detection rules' thresholds on purpose: an indicator
    only corroborates an alert raised elsewhere, and one indicator alone never
    confirms it.
    """

    #: Distinct failed connections from the source to the alert's service.
    failed_connections: int = 5
    #: Distinct ports with failed connections on one local host.
    failed_ports_on_one_host: int = 5
    #: Distinct local hosts with failed connections from the source.
    hosts_with_failed_connections: int = 5
    #: Protocol anomalies from the source, ignored names (checksums) excluded.
    protocol_anomalies: int = 5
    #: Distinct query names from the source that the suspicious_dns name test flags.
    suspicious_dns_names: int = 2
    #: Distinct NXDOMAIN answers to the source.
    nxdomain_answers: int = 5
    #: Distinct names queried by the source under one parent domain.
    unique_subdomains: int = 10
    #: Indicator kinds needed to confirm without a related local alert (at least 2).
    indicators_to_confirm: int = 2
    #: Most events examined per vote (the newest).
    max_events: int = 5_000

    def __post_init__(self) -> None:
        for name in self.__dataclass_fields__:
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be at least 1")
        if self.indicators_to_confirm < 2:
            raise ValueError("indicators_to_confirm must be at least 2: one indicator alone never confirms")
        if self.max_events > 10_000:
            raise ValueError("max_events must be at most 10000")


@dataclass(slots=True)
class Indicator:
    """One kind of suspicious local observation about the alert's source."""

    kind: str
    #: Whether it describes the kind of activity the alert reports.
    relevant: bool
    count: int
    #: Short explanation for the vote summary.
    detail: str
    event_ids: list[str] = field(default_factory=list)
    alert_ids: list[str] = field(default_factory=list)


@dataclass(slots=True)
class LocalEvidence:
    """What the evaluator found about one alert (exposed for tests and explanations)."""

    since: datetime
    until: datetime
    events_examined: int
    events_total: int
    related_alerts: list[Alert]
    other_alerts: list[Alert]
    indicators: list[Indicator]
    #: The newest examined events (shown when nothing suspicious was found).
    sample_event_ids: list[str] = field(default_factory=list)

    @property
    def relevant(self) -> list[Indicator]:
        return [i for i in self.indicators if i.relevant]


class LocalEvidenceEvaluator:
    """Default vote policy: evidence-based comparison of a peer's alert with this node's own data.

    See the module documentation for the indicators and the decision order.
    """

    def __init__(
        self,
        database: Database,
        *,
        allowlist: Iterable[IPv4Network | IPv6Network] = (),
        window_seconds: float = 900.0,
        max_references: int = 10,
        detection: DetectionConfig | None = None,
        thresholds: EvidenceThresholds | None = None,
    ) -> None:
        self._alerts = AlertRepository(database)
        self._events = EventRepository(database)
        self._allowlist = tuple(allowlist)
        self._window = timedelta(seconds=window_seconds)
        self._max_references = max(1, min(max_references, MAX_EVIDENCE_REFERENCES))
        self._detection = detection if detection is not None else DetectionConfig()
        self._thresholds = thresholds if thresholds is not None else EvidenceThresholds()
        self._dns = SuspiciousDnsRule(self._detection.suspicious_dns, self._detection)

    async def evaluate(self, alert: Alert) -> tuple[VoteDecision, VoteEvidence]:
        source = alert.source_ip
        if source is None:
            return VoteDecision.ABSTAIN, VoteEvidence(
                summary="The alert names no source address, so this node has nothing to compare it with."
            )
        for network in self._allowlist:
            if source.version == network.version and source in network:
                return VoteDecision.REJECT, VoteEvidence(
                    summary=f"Source {source} is in this node's allowlist ({network}): "
                    "its activity is considered legitimate here."
                )
        false_positive = self.documented_false_positive(alert)
        if false_positive is not None:
            return VoteDecision.REJECT, VoteEvidence(summary=_clip(false_positive))
        evidence = await self.gather(alert)
        return self.decide(alert, evidence)

    # Reliable false positives ------------------------------------------------------

    def documented_false_positive(self, alert: Alert) -> str | None:
        """Why the alert's own evidence is a false positive by this project's documented rules, if it is.

        Only one pattern is reliable from the fields an alert carries: a
        suspicious_dns alert whose only indicator is suspicious names, every one
        of them under ``suspicious_dns.ignored_suffixes`` (by default the
        reverse-DNS zones, whose names are long by design). This node's policy
        never treats those names as suspicious, like an allowlisted source.
        The alert's name list must be complete (``sample_names`` keeps at most
        ``EVIDENCE_SAMPLES``), and no other indicator may be claimed.
        """
        if alert.category is not AlertCategory.SUSPICIOUS_DNS:
            return None
        indicators = alert.evidence.get("indicators")
        names = alert.evidence.get("sample_names")
        if not isinstance(indicators, dict) or set(indicators) != {"suspicious_names"}:
            return None
        flagged = indicators["suspicious_names"]
        if not isinstance(flagged, int) or isinstance(flagged, bool) or flagged < 1:
            return None
        if not isinstance(names, list) or not names or not all(isinstance(n, str) and n for n in names):
            return None
        if len(names) >= EVIDENCE_SAMPLES and len(names) < flagged:
            return None  # the alert may have flagged names it does not list
        suffixes = self._detection.suspicious_dns.ignored_suffixes
        cleaned = [n.strip(".").lower() for n in names]
        if not suffixes or not all(any(n == s or n.endswith("." + s) for s in suffixes) for n in cleaned):
            return None
        return (
            f"REJECT: every name the alert flags ({len(cleaned)}, e.g. {cleaned[0][:60]}) is under a DNS "
            f"suffix this node's detection policy never treats as suspicious ({', '.join(suffixes)[:120]}), "
            "and the alert claims nothing else: it is a known false positive here."
        )

    # Local evidence ------------------------------------------------------------------

    async def gather(self, alert: Alert) -> LocalEvidence:
        """This node's alerts, events and indicators about the alert's source in the evidence window."""
        assert alert.source_ip is not None
        source = alert.source_ip
        since, until = alert.first_seen - self._window, alert.last_seen + self._window
        # Event time on both sides: when the activity happened, not when it was detected.
        own = await self._alerts.query(source_ip=str(source), seen_since=since, seen_until=until,
                                       limit=MAX_LOCAL_ALERTS)
        related = [a for a in own if _same_activity(a, alert)]
        others = [a for a in own if not _same_activity(a, alert)]

        cap = self._thresholds.max_events
        sent = await self._events.query(source_ip=str(source), since=since, until=until, limit=cap)
        # Suricata DNS answers name the server as source and the client as destination.
        answers = await self._events.query(destination_ip=str(source), event_type="suricata.dns",
                                           since=since, until=until, limit=cap)
        events = list({e.event_id: e for e in [*sent, *answers]}.values())
        total = await self._events.count(source_ip=str(source), since=since, until=until)
        total += await self._events.count(destination_ip=str(source), event_type="suricata.dns",
                                          since=since, until=until)

        indicators = self._indicators(alert, source, events)
        if others:
            rules = sorted({a.rule_id for a in others})
            indicators.append(Indicator(
                kind="other_local_alerts", relevant=False, count=len(others),
                detail=f"{len(others)} own alert(s) of another kind ({', '.join(rules)})",
                alert_ids=[a.alert_id for a in others],
            ))
        sample = [e.event_id for e in sorted(events, key=lambda e: e.timestamp, reverse=True)[: self._max_references]]
        return LocalEvidence(since, until, len(events), max(total, len(events)), related, others, indicators, sample)

    def _indicators(self, alert: Alert, source: IPAddress, events: Sequence[SecurityEvent]) -> list[Indicator]:
        found: list[Indicator | None] = []
        category = alert.category
        if category is AlertCategory.REPEATED_CONNECTIONS:
            found.append(self._failed_connections_to_service(alert, source, events))
        elif category is AlertCategory.TRAFFIC_ANOMALY:
            claimed = _claimed_anomaly_indicators(alert)
            if "failed_ports_on_one_host" in claimed:
                found.append(self._failed_ports_on_one_host(source, events))
            if "hosts_with_failed_connections" in claimed:
                found.append(self._hosts_with_failed_connections(source, events))
            if "protocol_anomalies" in claimed:
                found.append(self._protocol_anomalies(source, events))
        elif category is AlertCategory.SUSPICIOUS_DNS:
            found.extend(self._dns_indicators(source, events))
        elif category is AlertCategory.IDS_SIGNATURE:
            found.extend(self._signature_indicators(alert, source, events))
        found.append(self._zeek_notices(source, events))
        if category is not AlertCategory.IDS_SIGNATURE:
            found.append(self._suricata_alerts(source, events))
        return [i for i in found if i is not None]

    # Relevant indicators -------------------------------------------------------------

    def _failed_connections_to_service(
        self, alert: Alert, source: IPAddress, events: Sequence[SecurityEvent]
    ) -> Indicator | None:
        """Failed connections to the alert's service port (any local host: nodes watch different hosts)."""
        by_service: dict[tuple[int, str | None], dict[Any, str]] = defaultdict(dict)
        for event in _connections_from(source, events):
            if not _connection_failed(event) or event.destination_port is None:
                continue
            if alert.destination_port is not None and event.destination_port != alert.destination_port:
                continue
            if alert.protocol is not None and event.protocol != alert.protocol:
                continue
            by_service[(event.destination_port, event.protocol)].setdefault(_connection_key(event), event.event_id)
        if not by_service:
            return None
        (port, protocol), connections = max(by_service.items(), key=lambda item: len(item[1]))
        if len(connections) < self._thresholds.failed_connections:
            return None
        return Indicator(
            kind="failed_connections_to_service", relevant=True, count=len(connections),
            detail=f"{len(connections)} failed connection(s) to port {port}/{protocol or '?'}",
            event_ids=list(connections.values()),
        )

    def _failed_ports_on_one_host(self, source: IPAddress, events: Sequence[SecurityEvent]) -> Indicator | None:
        ports: dict[Any, dict[Any, str]] = defaultdict(dict)
        for event in _connections_from(source, events):
            if _connection_failed(event) and event.destination_ip is not None and event.destination_port is not None:
                ports[event.destination_ip].setdefault((event.destination_port, event.protocol), event.event_id)
        if not ports:
            return None
        host, probed = max(ports.items(), key=lambda item: len(item[1]))
        if len(probed) < self._thresholds.failed_ports_on_one_host:
            return None
        return Indicator(
            kind="failed_ports_on_one_host", relevant=True, count=len(probed),
            detail=f"failed connections to {len(probed)} port(s) of {host}",
            event_ids=list(probed.values()),
        )

    def _hosts_with_failed_connections(self, source: IPAddress, events: Sequence[SecurityEvent]) -> Indicator | None:
        hosts: dict[Any, str] = {}
        for event in _connections_from(source, events):
            if _connection_failed(event) and event.destination_ip is not None:
                hosts.setdefault(event.destination_ip, event.event_id)
        if len(hosts) < self._thresholds.hosts_with_failed_connections:
            return None
        return Indicator(
            kind="hosts_with_failed_connections", relevant=True, count=len(hosts),
            detail=f"failed connections to {len(hosts)} local host(s)", event_ids=list(hosts.values()),
        )

    def _protocol_anomalies(self, source: IPAddress, events: Sequence[SecurityEvent]) -> Indicator | None:
        ignored = set(self._detection.unusual_traffic.ignored_anomalies)
        names: dict[str, int] = defaultdict(int)
        ids: list[str] = []
        for event in events:
            if event.event_type not in ANOMALY_EVENTS or event.source_ip != source:
                continue
            name = _anomaly_name(event)
            if name in ignored:
                continue  # NIC checksum offloading on the monitoring host, not the traffic
            names[str(name or "unnamed")] += 1
            ids.append(event.event_id)
        if len(ids) < self._thresholds.protocol_anomalies:
            return None
        return Indicator(
            kind="protocol_anomalies", relevant=True, count=len(ids),
            detail=f"{len(ids)} protocol anomaly(ies) ({_top(names)})", event_ids=ids,
        )

    def _dns_indicators(self, source: IPAddress, events: Sequence[SecurityEvent]) -> list[Indicator]:
        cfg, limits = self._detection.suspicious_dns, self._thresholds
        suspicious: dict[str, str] = {}
        nxdomain: dict[Any, str] = {}
        subdomains: dict[str, dict[str, str]] = defaultdict(dict)
        for event in events:
            if event.event_type not in ("zeek.dns", "suricata.dns"):
                continue
            obs = _dns_observation(event)
            if obs is None or obs.client != source:
                continue
            if any(obs.name == s or obs.name.endswith("." + s) for s in cfg.ignored_suffixes):
                continue  # reverse DNS: never suspicious
            if obs.is_query and self._dns.name_reason(obs.name):
                suspicious.setdefault(obs.name, event.event_id)
            if obs.is_nxdomain:
                nxdomain.setdefault((obs.name, obs.transaction), event.event_id)
            labels = obs.name.split(".")
            if obs.is_query and len(labels) > 2:
                subdomains[".".join(labels[-2:])].setdefault(obs.name, event.event_id)
        found = []
        if len(suspicious) >= limits.suspicious_dns_names:
            samples = ", ".join(name[:40] for name in list(suspicious)[:2])
            found.append(Indicator(
                kind="suspicious_dns_names", relevant=True, count=len(suspicious),
                detail=f"{len(suspicious)} suspicious query name(s), e.g. {samples}",
                event_ids=list(suspicious.values()),
            ))
        if len(nxdomain) >= limits.nxdomain_answers:
            found.append(Indicator(
                kind="nxdomain_answers", relevant=True, count=len(nxdomain),
                detail=f"{len(nxdomain)} NXDOMAIN answer(s)", event_ids=list(nxdomain.values()),
            ))
        if subdomains:
            parent, names = max(subdomains.items(), key=lambda item: len(item[1]))
            if len(names) >= limits.unique_subdomains:
                found.append(Indicator(
                    kind="unique_subdomains", relevant=True, count=len(names),
                    detail=f"{len(names)} distinct name(s) under {parent[:60]}", event_ids=list(names.values()),
                ))
        return found

    def _signature_indicators(
        self, alert: Alert, source: IPAddress, events: Sequence[SecurityEvent]
    ) -> list[Indicator]:
        signature_id = alert.evidence.get("signature_id")
        if isinstance(signature_id, bool) or not isinstance(signature_id, int):
            signature_id = None  # the alert names no signature: only severity can be compared
        minimum = self._detection.suricata_alerts.min_severity
        same: list[str] = []
        other: dict[Any, list[str]] = defaultdict(list)
        for event in events:
            if event.event_type != "suricata.alert" or event.source_ip != source:
                continue
            sid = _signature_id(event)
            if signature_id is not None and sid == signature_id:
                same.append(event.event_id)
            elif event.severity is not None and event.severity.rank >= minimum.rank:
                other[sid].append(event.event_id)
        found = []
        if same:
            found.append(Indicator(
                kind="same_signature", relevant=True, count=len(same),
                detail=f"{len(same)} Suricata alert(s) with the same signature (sid {signature_id})",
                event_ids=same,
            ))
        if other:
            ids = [i for group in other.values() for i in group]
            sids = ", ".join(str(s) for s in list(other)[:3])
            found.append(Indicator(
                kind="high_severity_signature", relevant=True, count=len(ids),
                detail=f"{len(ids)} other Suricata alert(s) at {minimum.value} severity or above (sid {sids})",
                event_ids=ids,
            ))
        return found

    # Supporting indicators -----------------------------------------------------------

    def _zeek_notices(self, source: IPAddress, events: Sequence[SecurityEvent]) -> Indicator | None:
        notes: dict[str, int] = defaultdict(int)
        ids: list[str] = []
        for event in events:
            if event.event_type == "zeek.notice" and event.source_ip == source:
                notes[str(event.raw_event.get("note") or "notice")[:60]] += 1
                ids.append(event.event_id)
        if not ids:
            return None
        return Indicator(kind="zeek_notices", relevant=False, count=len(ids),
                         detail=f"{len(ids)} Zeek notice(s) ({_top(notes)})", event_ids=ids)

    def _suricata_alerts(self, source: IPAddress, events: Sequence[SecurityEvent]) -> Indicator | None:
        sids: dict[str, int] = defaultdict(int)
        ids: list[str] = []
        for event in events:
            if (event.event_type == "suricata.alert" and event.source_ip == source and event.severity is not None
                    and event.severity.rank >= SUPPORTING_SURICATA_SEVERITY.rank):
                sids[f"sid {_signature_id(event)}"] += 1
                ids.append(event.event_id)
        if not ids:
            return None
        return Indicator(kind="suricata_alerts", relevant=False, count=len(ids),
                         detail=f"{len(ids)} Suricata alert(s) ({_top(sids)})", event_ids=ids)

    # Decision ------------------------------------------------------------------------

    def decide(self, alert: Alert, evidence: LocalEvidence) -> tuple[VoteDecision, VoteEvidence]:
        source, category = alert.source_ip, alert.category.value
        period = f"between {_hhmm(evidence.since)} and {_hhmm(evidence.until)} UTC"
        examined = _examined(evidence)
        indicators = evidence.indicators
        relevant = evidence.relevant

        if evidence.related_alerts:
            count = len(evidence.related_alerts)
            rules = ", ".join(sorted({a.rule_id for a in evidence.related_alerts}))
            extra = f" Other indicators: {_details(indicators)}." if indicators else ""
            return VoteDecision.CONFIRM, self._evidence(
                f"CONFIRM: this node raised {count} alert(s) of its own on {source} of the same kind "
                f"({category}: {rules}) {period}.{extra} {examined}",
                evidence, alerts=[*evidence.related_alerts, *evidence.other_alerts],
            )
        if relevant and len(indicators) >= self._thresholds.indicators_to_confirm:
            return VoteDecision.CONFIRM, self._evidence(
                f"CONFIRM: {len(indicators)} independent local indicator(s) on {source} {period}, "
                f"{len(relevant)} of them about {category}: {_details(indicators)}. {examined}",
                evidence, alerts=evidence.other_alerts,
            )
        if indicators:
            if relevant:
                why = (f"only one indicator ({_details(indicators)}); confirming needs "
                       f"{self._thresholds.indicators_to_confirm} independent kinds")
            else:
                why = (f"its indicators ({_details(indicators)}) are not about {category}, "
                       "and another kind of activity does not show the reported one happened")
            return VoteDecision.ABSTAIN, self._evidence(
                f"ABSTAIN: evidence on {source} {period} is not conclusive: {why}. {examined}",
                evidence, alerts=evidence.other_alerts,
            )
        if evidence.events_examined:
            return VoteDecision.ABSTAIN, VoteEvidence(
                summary=_clip(
                    f"ABSTAIN: this node saw {evidence.events_total} event(s) from {source} {period} with no "
                    f"suspicious indicator about {category}; that does not show the alert is wrong. {examined}"
                ),
                related_event_ids=tuple(evidence.sample_event_ids),
                observed_events=evidence.events_examined,
            )
        return VoteDecision.ABSTAIN, VoteEvidence(
            summary=_clip(f"ABSTAIN: this node saw no traffic from {source} {period}.")
        )

    def _evidence(self, summary: str, evidence: LocalEvidence, *, alerts: Sequence[Alert]) -> VoteEvidence:
        event_ids = _round_robin([i.event_ids for i in evidence.indicators], self._max_references)
        return VoteEvidence(
            summary=_clip(summary),
            related_alert_ids=tuple(dict.fromkeys(a.alert_id for a in alerts))[: self._max_references],
            related_event_ids=tuple(event_ids),
            observed_events=evidence.events_examined,
        )


# --- Helpers ---------------------------------------------------------------------------


def _same_activity(own: Alert, alert: Alert) -> bool:
    """Whether an own alert reports the same kind of activity as the peer's alert."""
    if own.category is not alert.category:
        return False
    return own.category is not AlertCategory.OTHER or own.rule_id == alert.rule_id


def _claimed_anomaly_indicators(alert: Alert) -> set[str]:
    """Local indicators matching what an unusual_traffic alert claims (all of them if it does not say)."""
    claims = alert.evidence.get("indicators")
    if isinstance(claims, dict):
        named = {_ANOMALY_CLAIMS[c] for c in claims if c in _ANOMALY_CLAIMS}
        if named:
            return named
    return set(_ANOMALY_CLAIMS.values())


def _connections_from(source: IPAddress, events: Sequence[SecurityEvent]) -> Iterable[SecurityEvent]:
    return (e for e in events if e.event_type in CONNECTION_EVENTS and e.source_ip == source)


def _anomaly_name(event: SecurityEvent) -> Any:
    raw = event.raw_event
    if event.event_type == "zeek.weird":
        return raw.get("name")
    anomaly = raw.get("anomaly")
    return anomaly.get("event") if isinstance(anomaly, dict) else None


def _signature_id(event: SecurityEvent) -> Any:
    alert = event.raw_event.get("alert")
    return alert.get("signature_id") if isinstance(alert, dict) else None


def _top(counts: Mapping[str, int], n: int = 2) -> str:
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return ", ".join(name for name, _ in ordered[:n]) + (", ..." if len(ordered) > n else "")


def _details(indicators: Sequence[Indicator]) -> str:
    return "; ".join(i.detail for i in indicators)


def _examined(evidence: LocalEvidence) -> str:
    alerts = len(evidence.related_alerts) + len(evidence.other_alerts)
    events = (f"{evidence.events_examined} event(s)" if evidence.events_examined == evidence.events_total
              else f"the newest {evidence.events_examined} of {evidence.events_total} event(s)")
    return f"Examined {events} and {alerts} own alert(s)."


def _hhmm(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M")


def _round_robin(groups: Sequence[Sequence[str]], limit: int) -> list[str]:
    """Up to ``limit`` distinct ids, taking from each group in turn so every indicator is represented."""
    chosen: dict[str, None] = {}
    depth = 0
    while len(chosen) < limit and any(depth < len(g) for g in groups):
        for group in groups:
            if depth < len(group) and len(chosen) < limit:
                chosen.setdefault(group[depth])
        depth += 1
    return list(chosen)


def _clip(text: str) -> str:
    return text if len(text) <= MAX_SUMMARY else text[: MAX_SUMMARY - 3] + "..."
