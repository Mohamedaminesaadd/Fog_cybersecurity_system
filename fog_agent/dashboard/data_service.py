"""Turns what the nodes answered into tables and figures for the dashboard.

Pure functions, no Streamlit: everything shown comes from the nodes' APIs
(or, for response times, from the dashboard's own measurements). Nothing is
estimated. Totals only cover the nodes that answered, and say so.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime

import pandas as pd

from fog_agent.communication.schemas import EventList
from fog_agent.dashboard.api_client import ApiResult, ClusterSnapshot
from fog_agent.models.votes import RoundResult, RoundStatus, TallyOutcome

EVENT_COLUMNS = ["node", "timestamp", "source", "event_type", "source_ip", "source_port", "destination_ip",
                 "destination_port", "protocol", "severity", "event_id"]
ALERT_COLUMNS = ["alert_id", "origin", "attack_type", "rule", "source_ip", "destination_ip", "severity",
                 "confidence", "timestamp", "assessment", "collaborative_status"]
VOTING_COLUMNS = ["alert_id", "round", "computed_by", "origin", "confirm", "reject", "abstain", "votes",
                  "eligible", "quorum", "status", "provisional_result", "final_result", "missing_voters",
                  "excluded_voters", "closes_at", "round_id"]
HEALTH_COLUMNS = ["node", "api", "response_ms", "node_status", "database", "collectors", "peers_online",
                  "outbox", "problems", "last_error"]


# --- Overview -------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Overview:
    configured_nodes: int
    online_nodes: int
    offline_nodes: list[str]
    #: Nodes whose storage counters are included in the totals below, and those that are not.
    reporting_nodes: list[str]
    not_reporting: list[str]
    events: int
    alerts: int
    peer_alerts: int
    #: Distinct voting rounds known to the reachable nodes.
    rounds: int
    #: Rounds by status, each counted once (from the view of the node that computed it first).
    round_statuses: dict[str, int] = field(default_factory=dict)
    final_outcomes: dict[str, int] = field(default_factory=dict)


def overview(snapshot: ClusterSnapshot) -> Overview:
    online = [n for n in snapshot.nodes if n.online]
    reporting = [n for n in online if n.status.ok and n.status.data.storage]  # type: ignore[union-attr]
    totals = Counter()
    for node in reporting:
        totals.update(node.status.data.storage)  # type: ignore[union-attr]
    rounds = _distinct_rounds(snapshot)
    statuses = Counter(r.status.value for r in rounds)
    outcomes = Counter(r.outcome.value for r in rounds if r.status is RoundStatus.FINAL and r.outcome)
    return Overview(
        configured_nodes=len(snapshot.nodes),
        online_nodes=len(online),
        offline_nodes=[n.node.node_id for n in snapshot.nodes if not n.online],
        reporting_nodes=[n.node.node_id for n in reporting],
        not_reporting=[n.node.node_id for n in snapshot.nodes if n not in reporting],
        events=totals["events"],
        alerts=totals["alerts"],
        peer_alerts=totals["peer_alerts"],
        rounds=len(rounds),
        round_statuses=dict(statuses),
        final_outcomes=dict(outcomes),
    )


def _distinct_rounds(snapshot: ClusterSnapshot) -> list[RoundResult]:
    """One result per round: the origin node's own view when it answered, else the first available."""
    chosen: dict[str, RoundResult] = {}
    for node in snapshot.nodes:
        for result in node.rounds.data or []:
            current = chosen.get(result.round_id)
            if current is None or (result.computed_by == result.origin_node_id != current.computed_by):
                chosen[result.round_id] = result
    return list(chosen.values())


# --- Fog nodes --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NodeCard:
    node_id: str
    address: str
    online: bool
    api_status: str
    response_ms: float | None
    node_status: str | None
    peers_online: int | None
    peers_total: int | None
    #: How this node sees each of its peers: (peer, status, last seen).
    peer_view: list[tuple[str, str, datetime | None]]
    problems: list[str]
    last_success: datetime | None


def node_cards(snapshot: ClusterSnapshot, last_success: Mapping[str, datetime] | None = None) -> list[NodeCard]:
    cards = []
    for node in snapshot.nodes:
        health = node.health
        report = health.data
        peers = [(info.node_id, info.status.value, info.last_seen)
                 for info in (node.peers.data or []) if not info.is_self]
        cards.append(NodeCard(
            node_id=node.node.node_id,
            address=f"{node.node.address}:{node.node.port}",
            online=node.online,
            api_status="answering" if health.ok else (health.error or "no answer"),
            response_ms=health.latency_ms,
            node_status=report.status if report else None,
            peers_online=report.peers_online if report else None,
            peers_total=report.peers_total if report else None,
            peer_view=peers,
            problems=list(report.problems) if report else [],
            last_success=(last_success or {}).get(node.node.node_id),
        ))
    return cards


def update_last_success(previous: Mapping[str, datetime], snapshot: ClusterSnapshot) -> dict[str, datetime]:
    """Remember when each node last answered ``/health`` (kept across refreshes by the app)."""
    updated = dict(previous)
    for node in snapshot.nodes:
        if node.online:
            updated[node.node.node_id] = node.health.fetched_at
    return updated


# --- Security events ----------------------------------------------------------------------


def events_frame(results: Iterable[ApiResult[EventList]]) -> pd.DataFrame:
    rows = []
    for result in results:
        if not result.ok:
            continue
        for event in result.data.events:  # type: ignore[union-attr]
            rows.append({
                "node": event.node_id,
                "timestamp": event.timestamp,
                "source": event.source.value,
                "event_type": event.event_type,
                "source_ip": _text(event.source_ip),
                "source_port": event.source_port,
                "destination_ip": _text(event.destination_ip),
                "destination_port": event.destination_port,
                "protocol": event.protocol,
                "severity": event.severity.value if event.severity else None,
                "event_id": event.event_id,
            })
    frame = pd.DataFrame(rows, columns=EVENT_COLUMNS)
    return frame.sort_values("timestamp", ascending=False, ignore_index=True) if rows else frame


def failed_nodes(results: Iterable[ApiResult[object]]) -> dict[str, str]:
    """Node → error, for the requests that did not succeed."""
    return {result.node_id: result.error or "no data" for result in results if not result.ok}


# --- Security alerts -------------------------------------------------------------------------


def collaborative_status(rounds: Iterable[RoundResult]) -> str:
    """The alert's standing as its origin node sees it (``GET /rounds`` on that node)."""
    ordered = sorted(rounds, key=lambda r: r.round)
    final = next((r for r in ordered if r.status is RoundStatus.FINAL), None)
    if final is not None:
        return f"final: {final.outcome.value if final.outcome else 'none'}"
    if not ordered:
        return "not put to a vote"
    latest = ordered[-1]
    return latest.status.value.replace("_", " ") + f" (round {latest.round})"


def alerts_frame(snapshot: ClusterSnapshot) -> pd.DataFrame:
    """Each node's own alerts, with their collaborative status from that node's rounds."""
    rows = []
    for node in snapshot.nodes:
        if not node.alerts.ok:
            continue
        by_alert: dict[str, list[RoundResult]] = {}
        for result in node.rounds.data or []:
            by_alert.setdefault(result.alert_id, []).append(result)
        for record in node.alerts.data.alerts:  # type: ignore[union-attr]
            alert = record.alert
            rounds = by_alert.get(alert.alert_id, [])
            confirmed = any(r.status is RoundStatus.FINAL and r.outcome is TallyOutcome.CONFIRMED for r in rounds)
            rows.append({
                "alert_id": alert.alert_id,
                "origin": alert.origin_node_id,
                "attack_type": alert.category.value,
                "rule": alert.rule_id,
                "source_ip": _text(alert.source_ip),
                "destination_ip": _text(alert.destination_ip),
                "severity": alert.severity.value,
                "confidence": alert.confidence,
                "timestamp": alert.created_at,
                "assessment": "collaboratively_confirmed_threat" if confirmed else alert.assessment.value,
                "collaborative_status": collaborative_status(rounds),
            })
    frame = pd.DataFrame(rows, columns=ALERT_COLUMNS)
    return frame.sort_values("timestamp", ascending=False, ignore_index=True) if rows else frame


# --- Collaborative voting -----------------------------------------------------------------------


def voting_frame(snapshot: ClusterSnapshot) -> pd.DataFrame:
    """One row per round and per node that computed it: nodes count independently and can differ."""
    rows = []
    for node in snapshot.nodes:
        for r in node.rounds.data or []:
            is_open = not r.status.is_closed
            rows.append({
                "alert_id": r.alert_id,
                "round": r.round,
                "computed_by": r.computed_by,
                "origin": r.origin_node_id,
                "confirm": r.confirm_count,
                "reject": r.reject_count,
                "abstain": r.abstain_count,
                "votes": r.votes_counted,
                "eligible": len(r.eligible_voters),
                "quorum": r.quorum,
                "status": r.status.value,
                "provisional_result": r.outcome.value if is_open and r.outcome else None,
                "final_result": (r.outcome.value if r.status is RoundStatus.FINAL and r.outcome
                                 else "no result" if r.status is RoundStatus.INSUFFICIENT_PARTICIPATION else None),
                "missing_voters": ", ".join(r.missing_voters),
                "excluded_voters": ", ".join(r.excluded_voters),
                "closes_at": r.closes_at,
                "round_id": r.round_id,
            })
    frame = pd.DataFrame(rows, columns=VOTING_COLUMNS)
    return frame.sort_values(["closes_at", "computed_by"], ascending=[False, True], ignore_index=True) if rows else frame


def origin_view(frame: pd.DataFrame) -> pd.DataFrame:
    """Rows computed by each round's origin node (the view the origin acts on)."""
    if frame.empty:
        return frame
    return frame[frame["computed_by"] == frame["origin"]].reset_index(drop=True)


# --- System health ------------------------------------------------------------------------------


def health_frame(snapshot: ClusterSnapshot) -> pd.DataFrame:
    rows = []
    for node in snapshot.nodes:
        report = node.health.data
        status = node.status.data
        collectors = None
        if status is not None:
            collectors = ", ".join(f"{c.name.removeprefix('collector:')}: {c.state}"
                                   for c in status.components if c.name.startswith("collector:"))
        errors = [r.error for r in (node.health, node.status, node.peers) if r.error]
        rows.append({
            "node": node.node.node_id,
            "api": "answering" if node.online else "unreachable",
            "response_ms": node.health.latency_ms,
            "node_status": report.status if report else None,
            "database": report.database if report else None,
            "collectors": collectors,
            "peers_online": f"{report.peers_online}/{report.peers_total}" if report else None,
            "outbox": sum(report.outbox.values()) if report else None,
            "problems": "; ".join(report.problems) if report and report.problems else "",
            "last_error": errors[0] if errors else "",
        })
    return pd.DataFrame(rows, columns=HEALTH_COLUMNS)


def peer_links(snapshot: ClusterSnapshot) -> pd.DataFrame:
    """How each reachable node sees each of its peers (``GET /nodes``): status and last contact."""
    rows = [
        {"node": node.node.node_id, "peer": info.node_id, "status": info.status.value,
         "last_seen": info.last_seen, "last_error": info.last_error or ""}
        for node in snapshot.nodes for info in (node.peers.data or []) if not info.is_self
    ]
    return pd.DataFrame(rows, columns=["node", "peer", "status", "last_seen", "last_error"])


def collector_frame(snapshot: ClusterSnapshot) -> pd.DataFrame:
    """Collector counters reported by each node's ``GET /status``."""
    rows = []
    for node in snapshot.nodes:
        if not node.status.ok:
            continue
        status = node.status.data
        states = {c.name.removeprefix("collector:"): c for c in status.components if c.name.startswith("collector:")}  # type: ignore[union-attr]
        for name, component in states.items():
            counters = status.collectors.get(name, {})  # type: ignore[union-attr]
            rows.append({"node": node.node.node_id, "collector": name, "state": component.state,
                         "restarts": component.restarts, "lines_read": counters.get("lines_read"),
                         "malformed_lines": counters.get("malformed_lines"), "rotations": counters.get("rotations"),
                         "last_error": component.last_error or ""})
    return pd.DataFrame(rows, columns=["node", "collector", "state", "restarts", "lines_read", "malformed_lines",
                                       "rotations", "last_error"])


def _text(value: object) -> str | None:
    return None if value is None else str(value)

