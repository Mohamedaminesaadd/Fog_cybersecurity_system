"""Synthetic test data builders.

All data here is invented. External addresses use the RFC 5737 documentation
ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24); internal addresses use
the FogShield WireGuard range. Never replace these with real sensor logs.
"""

from __future__ import annotations

import copy
from datetime import UTC, datetime, timedelta
from typing import Any

from fog_agent.models import (
    Alert,
    SecurityEvent,
    Vote,
    VotingRound,
    compute_alert_id,
)

T0 = datetime(2026, 11, 28, 14, 5, 0, tzinfo=UTC)

ATTACKER_IP = "203.0.113.10"

SYNTHETIC_SURICATA_ALERT: dict[str, Any] = {
    "timestamp": "2026-11-28T14:05:00.000000+0000",
    "flow_id": 1111111111111111,
    "in_iface": "eth0",
    "event_type": "alert",
    "src_ip": ATTACKER_IP,
    "src_port": 51515,
    "dest_ip": "10.8.0.1",
    "dest_port": 22,
    "proto": "TCP",
    "alert": {
        "action": "allowed",
        "gid": 1,
        "signature_id": 9000001,
        "rev": 1,
        "signature": "SYNTHETIC test signature",
        "category": "Attempted Administrator Privilege Gain",
        "severity": 1,
    },
}


def make_event(**overrides: Any) -> SecurityEvent:
    fields: dict[str, Any] = {
        "node_id": "FOG-01",
        "timestamp": T0,
        "source": "suricata",
        "event_type": "suricata.alert",
        "source_ip": ATTACKER_IP,
        "destination_ip": "10.8.0.1",
        "source_port": 51515,
        "destination_port": 22,
        "protocol": "tcp",
        "severity": "high",
        "raw_event": copy.deepcopy(SYNTHETIC_SURICATA_ALERT),
    }
    fields.update(overrides)
    return SecurityEvent(**fields)


def make_alert(**overrides: Any) -> Alert:
    fields: dict[str, Any] = {
        "alert_id": compute_alert_id("FOG-01", "repeated_connections", f"{ATTACKER_IP}|2026-11-28T14:05"),
        "origin_node_id": "FOG-01",
        "rule_id": "repeated_connections",
        "category": "repeated_connections",
        "severity": "medium",
        "assessment": "observed_suspicious_activity",
        "confidence": 0.5,
        "title": f"Repeated connection attempts from {ATTACKER_IP}",
        "description": "Synthetic alert used in tests.",
        "created_at": T0,
        "first_seen": T0,
        "last_seen": T0,
        "source_ip": ATTACKER_IP,
        "destination_ip": "10.8.0.1",
        "destination_port": 22,
        "protocol": "tcp",
        "event_ids": [],
        "evidence": {"attempts": 25, "window_seconds": 60, "threshold": 20},
    }
    fields.update(overrides)
    return Alert(**fields)


def make_round(**overrides: Any) -> VotingRound:
    """Round 1 on ``make_alert()`` (raised by FOG-01), opened by FOG-01 for five minutes."""
    fields: dict[str, Any] = {
        "alert_id": make_alert().alert_id,
        "round": 1,
        "origin_node_id": "FOG-01",
        "initiator_node_id": "FOG-01",
        "opened_at": T0,
        "closes_at": T0 + timedelta(minutes=5),
    }
    fields.update(overrides)
    return VotingRound(**fields)


def make_vote(**overrides: Any) -> Vote:
    """FOG-02's vote in round 1 on ``make_alert()``; ``vote_id`` is computed from the content."""
    fields: dict[str, Any] = {
        "alert_id": make_alert().alert_id,
        "round": 1,
        "voter_node_id": "FOG-02",
        "decision": "confirm",
        "timestamp": T0,
        "evidence": {"summary": "Synthetic: this node raised its own alert on the same source."},
    }
    fields.update(overrides)
    return Vote.create(**fields)
