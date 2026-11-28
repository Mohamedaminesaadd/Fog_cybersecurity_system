"""Local detection engine: runs the rules, correlates findings, applies cooldowns
and turns findings into structured :class:`~fog_agent.models.alerts.Alert` objects.

Each fog node runs its own detector on its own events; it needs no peer.

Assessment
----------
Every alert states how well it is supported, never that an attack is proven:

* ``observed_suspicious_activity``: confidence below
  ``correlation.local_detection_confidence`` (0.7 by default);
* ``locally_detected_threat``: at or above it, typically because the
  activity repeated or several independent indicators agree;
* ``collaboratively_confirmed_threat`` is **never** produced here. It only
  results from peer votes (see ``fog_agent.models.alerts.effective_assessment``).

Correlation
-----------
When a rule fires for a source IP, the detector looks for independent
indicators about the same source within ``correlation.window_seconds``:
alerts from *other* rules, Zeek notices, and Suricata alerts (except for the
Suricata rule itself). Each kind of indicator adds
``boost_per_corroboration`` to the confidence (capped at ``max_confidence``),
and the alert's evidence lists them and the related alert identifiers.

Cooldown
--------
After an alert, the same rule stays quiet for the same source for
``cooldown_seconds`` (event time), so a sustained scan yields one alert, not
thousands. The one exception is **escalation**: if the evidence grows from an
observation to a local detection during the cooldown, one escalated alert is
raised (``evidence.escalated_from`` names the earlier alert).

Identifiers
-----------
``alert_id`` hashes the node, the rule, the source IP, the cooldown period the
trigger falls in, and the assessment. It does not depend on wall-clock time,
so replaying the same events after a restart reproduces the same identifiers
and storage can drop the duplicates.
"""

from __future__ import annotations

import logging
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

from pydantic import TypeAdapter, ValidationError

from fog_agent.detection.rules import (
    BoundedMap,
    DetectionConfig,
    DetectionRule,
    Finding,
    IPAddress,
    RepeatedConnectionsRule,
    SuricataHighSeverityRule,
    SuspiciousDnsRule,
    UnusualTrafficRule,
)
from fog_agent.models.alerts import Alert, AlertAssessment, compute_alert_id
from fog_agent.models.common import NodeId, utc_now
from fog_agent.models.events import SecurityEvent

if TYPE_CHECKING:
    from fog_agent.config.settings import Settings

logger = logging.getLogger(__name__)

_NODE_ID = TypeAdapter(NodeId)
#: Recent alerts and sensor detections remembered per source for correlation.
MAX_CORRELATION_MEMORY = 50
MAX_RELATED_ALERTS = 10


@dataclass(frozen=True, slots=True)
class _Raised:
    ts: float
    rule_id: str
    alert_id: str


@dataclass(frozen=True, slots=True)
class _SensorDetection:
    ts: float
    kind: str
    detail: str


@dataclass(frozen=True, slots=True)
class _Cooldown:
    ts: float
    rank: int
    alert_id: str


@dataclass(frozen=True, slots=True)
class DetectorStats:
    events_processed: int
    alerts_raised: int
    #: Findings not turned into alerts because of a cooldown.
    alerts_suppressed: int
    allowlisted_events: int


class LocalDetector:
    """Runs the heuristic rules over one node's events and raises alerts."""

    def __init__(
        self,
        node_id: str,
        config: DetectionConfig | None = None,
        *,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        try:
            self.node_id: str = _NODE_ID.validate_python(node_id)
        except ValidationError:
            raise ValueError(f"invalid node id {node_id!r}") from None
        self.config = config if config is not None else DetectionConfig()
        cfg = self.config
        candidates: list[tuple[bool, DetectionRule]] = [
            (cfg.repeated_connections.enabled, RepeatedConnectionsRule(cfg.repeated_connections, cfg)),
            (cfg.suspicious_dns.enabled, SuspiciousDnsRule(cfg.suspicious_dns, cfg)),
            (cfg.suricata_alerts.enabled, SuricataHighSeverityRule(cfg.suricata_alerts, cfg)),
            (cfg.unusual_traffic.enabled, UnusualTrafficRule(cfg.unusual_traffic, cfg)),
        ]
        self.rules: list[DetectionRule] = [rule for enabled, rule in candidates if enabled]
        self._clock = clock
        self._cooldowns: BoundedMap[tuple[str, IPAddress], _Cooldown] = BoundedMap(cfg.max_tracked_keys)
        self._raised: BoundedMap[IPAddress, deque[_Raised]] = BoundedMap(cfg.max_tracked_keys)
        self._sensor: BoundedMap[IPAddress, deque[_SensorDetection]] = BoundedMap(cfg.max_tracked_keys)
        self._events = 0
        self._alerts = 0
        self._suppressed = 0

    @classmethod
    def from_settings(cls, settings: Settings) -> LocalDetector:
        return cls(settings.node_id, settings.detection)

    def process(self, events: Iterable[SecurityEvent]) -> list[Alert]:
        """Feed events (in time order where possible) and return the alerts they raise."""
        alerts: list[Alert] = []
        for event in events:
            self._events += 1
            self._remember_sensor_detection(event)
            for rule in self.rules:
                finding = rule.observe(event)
                if finding is not None:
                    alert = self._consider(finding, rule)
                    if alert is not None:
                        alerts.append(alert)
        return alerts

    @property
    def stats(self) -> DetectorStats:
        return DetectorStats(
            events_processed=self._events,
            alerts_raised=self._alerts,
            alerts_suppressed=self._suppressed,
            allowlisted_events=sum(rule.allowlisted_events for rule in self.rules),
        )

    # Correlation --------------------------------------------------------------

    def _remember_sensor_detection(self, event: SecurityEvent) -> None:
        """Keep sensor-side detections (Zeek notices, Suricata alerts) for correlation."""
        if event.source_ip is None:
            return
        raw = event.raw_event
        if event.event_type == "zeek.notice":
            kind, detail = "zeek_notice", str(raw.get("note") or "notice")
        elif event.event_type == "suricata.alert":
            alert = raw.get("alert")
            sid = alert.get("signature_id") if isinstance(alert, dict) else None
            kind, detail = "suricata_alert", f"sid:{sid}"
        else:
            return
        memory = self._sensor.setdefault(event.source_ip, lambda: deque(maxlen=MAX_CORRELATION_MEMORY))
        memory.append(_SensorDetection(event.timestamp.timestamp(), kind, detail[:80]))

    def _corroboration(self, finding: Finding) -> tuple[dict[str, set[str]], list[str]]:
        """Independent indicators about the same source near the finding's time."""
        window = self.config.correlation.window_seconds
        t = finding.trigger_time.timestamp()
        kinds: dict[str, set[str]] = {}
        related: list[str] = []
        for raised in self._raised.get(finding.subject) or ():
            if raised.rule_id != finding.rule_id and abs(t - raised.ts) <= window:
                kinds.setdefault(f"rule:{raised.rule_id}", set())
                related.append(raised.alert_id)
        for detection in self._sensor.get(finding.subject) or ():
            if abs(t - detection.ts) > window:
                continue
            if detection.kind == "suricata_alert" and finding.rule_id == SuricataHighSeverityRule.rule_id:
                continue  # the rule's own input is not independent evidence
            kinds.setdefault(detection.kind, set()).add(detection.detail)
        return kinds, related

    # Alerts -------------------------------------------------------------------

    def _consider(self, finding: Finding, rule: DetectionRule) -> Alert | None:
        corr = self.config.correlation
        kinds, related = self._corroboration(finding)
        confidence = round(min(corr.max_confidence, finding.confidence + corr.boost_per_corroboration * len(kinds)), 3)
        assessment = (
            AlertAssessment.LOCALLY_DETECTED
            if confidence >= corr.local_detection_confidence
            else AlertAssessment.OBSERVED
        )

        t = finding.trigger_time.timestamp()
        key = (finding.rule_id, finding.subject)
        previous = self._cooldowns.get(key)
        cooling = previous is not None and t - previous.ts < rule.cooldown_seconds
        if previous is not None and cooling and assessment.rank <= previous.rank:
            self._suppressed += 1
            return None
        bucket = int(t // max(rule.cooldown_seconds, 1.0))
        alert_id = compute_alert_id(self.node_id, finding.rule_id, f"{finding.subject}|{bucket}|{assessment.value}")
        if previous is not None and previous.alert_id == alert_id:
            self._suppressed += 1
            return None

        evidence = dict(finding.evidence)
        description = finding.description
        if kinds:
            evidence["correlated_with"] = {kind: sorted(details)[:5] for kind, details in sorted(kinds.items())}
            description += f" Corroborated by: {', '.join(sorted(kinds))}."
        if related:
            evidence["related_alert_ids"] = related[-MAX_RELATED_ALERTS:]
        if previous is not None and cooling:
            evidence["escalated_from"] = previous.alert_id

        try:
            alert = Alert(
                alert_id=alert_id,
                origin_node_id=self.node_id,
                rule_id=finding.rule_id,
                category=finding.category,
                severity=finding.severity,
                assessment=assessment,
                confidence=confidence,
                title=finding.title[:200],
                description=description[:2000],
                created_at=self._clock(),
                first_seen=finding.first_seen,
                last_seen=finding.last_seen,
                source_ip=str(finding.subject),
                destination_ip=str(finding.destination_ip) if finding.destination_ip is not None else None,
                destination_port=finding.destination_port,
                protocol=finding.protocol,
                event_ids=finding.event_ids,
                evidence=evidence,
            )
        except ValidationError:
            logger.exception(
                "could not build alert from finding",
                extra={"event": "detection.alert_invalid", "rule_id": finding.rule_id},
            )
            return None

        self._cooldowns[key] = _Cooldown(t, assessment.rank, alert_id)
        self._raised.setdefault(finding.subject, lambda: deque(maxlen=MAX_CORRELATION_MEMORY)).append(
            _Raised(t, finding.rule_id, alert_id)
        )
        self._alerts += 1
        logger.info(
            "raised alert",
            extra={
                "event": "detection.alert_raised",
                "alert_id": alert_id,
                "rule_id": finding.rule_id,
                "source_ip": str(finding.subject),
                "assessment": assessment.value,
                "confidence": confidence,
            },
        )
        return alert
