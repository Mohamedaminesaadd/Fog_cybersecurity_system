from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv6Address

import pytest
from pydantic import ValidationError

from fog_agent.models import (
    Alert,
    AlertAssessment,
    AlertCategory,
    EventSource,
    NodeInfo,
    NodeStatus,
    PeerNode,
    SecurityEvent,
    Severity,
    TallyOutcome,
    Vote,
    VoteDecision,
    VoteTally,
    compute_alert_id,
    compute_event_id,
    effective_assessment,
    stable_hash,
)
from fog_agent.models.alerts import MAX_EVENT_REFERENCES, MAX_EVIDENCE_BYTES
from fog_agent.models.votes import MAX_VOTE_REVISION
from tests.factories import SYNTHETIC_SURICATA_ALERT, T0, make_alert, make_event, make_vote

HEX_A = "a" * 64

# --- Shared helpers -------------------------------------------------------------


def test_severity_rank_follows_declaration_order():
    assert [s.rank for s in Severity] == [0, 1, 2, 3, 4]
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.MEDIUM.rank


def test_stable_hash_is_not_fooled_by_concatenation():
    assert stable_hash("ab", "c") != stable_hash("a", "bc")


def test_stable_hash_ignores_dict_key_order():
    assert stable_hash({"a": 1, "b": 2}) == stable_hash({"b": 2, "a": 1})


# --- SecurityEvent --------------------------------------------------------------


def test_event_id_is_derived_from_node_source_and_raw_content():
    event = make_event()

    assert len(event.event_id) == 64
    assert event.event_id == compute_event_id("FOG-01", EventSource.SURICATA, SYNTHETIC_SURICATA_ALERT)


def test_event_id_is_stable_across_rereads_regardless_of_key_order():
    reordered = dict(reversed(list(SYNTHETIC_SURICATA_ALERT.items())))

    assert make_event(raw_event=reordered).event_id == make_event().event_id


@pytest.mark.parametrize(
    "change",
    [
        {"node_id": "FOG-02"},
        {"source": "zeek", "event_type": "zeek.notice"},
        {"raw_event": {**SYNTHETIC_SURICATA_ALERT, "flow_id": 2222222222222222}},
    ],
)
def test_event_id_changes_with_node_source_or_content(change):
    assert make_event(**change).event_id != make_event().event_id


def test_explicit_valid_event_id_is_kept():
    assert make_event(event_id=HEX_A).event_id == HEX_A


@pytest.mark.parametrize("bad_id", ["abc", "A" * 64, "g" * 64])
def test_malformed_event_id_is_rejected(bad_id):
    with pytest.raises(ValidationError, match="event_id"):
        make_event(event_id=bad_id)


def test_naive_timestamp_is_rejected():
    with pytest.raises(ValidationError, match="timestamp"):
        make_event(timestamp=datetime(2026, 11, 28, 14, 5))


def test_timestamp_is_normalised_to_utc():
    plus_one = timezone(timedelta(hours=1))
    event = make_event(timestamp=datetime(2026, 11, 28, 15, 5, tzinfo=plus_one))

    assert event.timestamp == T0
    assert event.timestamp.utcoffset() == timedelta(0)


@pytest.mark.parametrize("text", ["2026-11-28T15:05:00+01:00", "2026-11-28T14:05:00Z"])
def test_timestamp_accepts_iso_strings_with_offset(text):
    assert make_event(timestamp=text).timestamp == T0


def test_ipv4_and_ipv6_addresses_are_parsed():
    event = make_event(source_ip="2001:db8::10", destination_ip="10.8.0.1")

    assert event.source_ip == IPv6Address("2001:db8::10")
    assert event.destination_ip == IPv4Address("10.8.0.1")


def test_network_fields_are_optional():
    event = make_event(source_ip=None, destination_ip=None, source_port=None, destination_port=None, protocol=None)

    assert event.source_ip is None and event.protocol is None


@pytest.mark.parametrize(
    "field_value",
    [
        {"source_ip": "999.1.1.1"},
        {"destination_ip": "not-an-ip"},
        {"source_port": -1},
        {"destination_port": 65536},
    ],
)
def test_invalid_addresses_and_ports_are_rejected(field_value):
    with pytest.raises(ValidationError):
        make_event(**field_value)


@pytest.mark.parametrize("value", [12345, b"\x0a\x08\x00\x01", 3.5, True])
def test_ip_addresses_must_be_text_never_numbers_or_bytes(value):
    # Pydantic alone would turn 12345 into 0.0.48.57: an address nobody reported.
    with pytest.raises(ValidationError, match="must be a string"):
        make_event(source_ip=value)
    with pytest.raises(ValidationError, match="must be a string"):
        make_alert(destination_ip=value)
    with pytest.raises(ValidationError, match="must be a string"):
        PeerNode(node_id="FOG-02", address=value, port=8800)


@pytest.mark.parametrize("value", [True, "80", 80.0])
def test_ports_must_be_real_integers(value):
    with pytest.raises(ValidationError):
        make_event(destination_port=value)
    with pytest.raises(ValidationError):
        make_alert(destination_port=value)


def test_severity_is_none_when_the_sensor_reports_none():
    assert make_event(severity=None).severity is None
    # severity omitted entirely
    event = SecurityEvent(node_id="FOG-01", timestamp=T0, source="zeek", event_type="zeek.conn", raw_event={})
    assert event.severity is None


def test_protocol_is_normalised_to_lower_case():
    assert make_event(protocol=" TCP ").protocol == "tcp"


def test_protocol_with_unsafe_characters_is_rejected():
    with pytest.raises(ValidationError, match="protocol"):
        make_event(protocol="tcp; drop")


def test_protocol_accepts_zeek_unknown_transport():
    # Standard Zeek conn.log value; 17 characters long.
    event = make_event(source="zeek", event_type="zeek.conn", protocol="unknown_transport")

    assert event.protocol == "unknown_transport"


def test_protocol_length_is_bounded():
    with pytest.raises(ValidationError, match="protocol"):
        make_event(protocol="x" * 33)


@pytest.mark.parametrize("event_type", ["Suricata.Alert", "suricata..alert", ".alert", "zeek conn", ""])
def test_event_type_must_be_dotted_lower_case(event_type):
    with pytest.raises(ValidationError, match="event_type"):
        make_event(event_type=event_type)


def test_unknown_source_is_rejected():
    with pytest.raises(ValidationError, match="source"):
        make_event(source="snort")


def test_unknown_severity_is_rejected():
    with pytest.raises(ValidationError, match="severity"):
        make_event(severity="urgent")


def test_raw_event_must_be_a_json_object():
    with pytest.raises(ValidationError, match="raw_event"):
        make_event(raw_event=["not", "an", "object"])


def test_unknown_fields_are_rejected():
    with pytest.raises(ValidationError, match="extra"):
        make_event(unexpected="value")


def test_missing_required_field_is_reported_not_crashing():
    with pytest.raises(ValidationError, match="raw_event"):
        SecurityEvent(
            node_id="FOG-01",
            timestamp=T0,
            source="suricata",
            event_type="suricata.alert",
            severity="high",
        )


def test_event_is_immutable():
    event = make_event()

    with pytest.raises(ValidationError):
        event.severity = Severity.LOW


def test_event_json_round_trip_preserves_everything():
    event = make_event()

    restored = SecurityEvent.model_validate_json(event.model_dump_json())

    assert restored == event
    assert restored.raw_event == SYNTHETIC_SURICATA_ALERT


# --- Alert ----------------------------------------------------------------------


def test_alert_json_round_trip():
    alert = make_alert()

    restored = Alert.model_validate_json(alert.model_dump_json())

    assert restored == alert
    assert restored.category is AlertCategory.REPEATED_CONNECTIONS


def test_compute_alert_id_is_deterministic_per_finding():
    first = compute_alert_id("FOG-01", "repeated_connections", "203.0.113.10|2026-11-28T14:05")
    again = compute_alert_id("FOG-01", "repeated_connections", "203.0.113.10|2026-11-28T14:05")
    later = compute_alert_id("FOG-01", "repeated_connections", "203.0.113.10|2026-11-28T14:06")
    other_node = compute_alert_id("FOG-02", "repeated_connections", "203.0.113.10|2026-11-28T14:05")

    assert first == again
    assert len({first, later, other_node}) == 3


def test_alert_evidence_size_is_bounded():
    # Canonical JSON of {"blob": "..."} adds 11 bytes around the string.
    make_alert(evidence={"blob": "x" * (MAX_EVIDENCE_BYTES - 11)})

    with pytest.raises(ValidationError, match="evidence"):
        make_alert(evidence={"blob": "x" * (MAX_EVIDENCE_BYTES - 10)})


def test_alert_evidence_must_be_json_compatible():
    with pytest.raises(ValidationError, match="evidence"):
        make_alert(evidence={"value": object()})


def test_alert_event_references_are_bounded():
    make_alert(event_ids=[HEX_A] * MAX_EVENT_REFERENCES)

    with pytest.raises(ValidationError, match="event_ids"):
        make_alert(event_ids=[HEX_A] * (MAX_EVENT_REFERENCES + 1))


@pytest.mark.parametrize("title", ["", "x" * 201])
def test_alert_title_length_is_bounded(title):
    with pytest.raises(ValidationError, match="title"):
        make_alert(title=title)


def test_alert_description_length_is_bounded():
    with pytest.raises(ValidationError, match="description"):
        make_alert(description="x" * 2001)


@pytest.mark.parametrize("rule_id", ["Bad Rule", "-leading-dash", "x" * 65])
def test_alert_rule_id_must_be_a_safe_identifier(rule_id):
    with pytest.raises(ValidationError, match="rule_id"):
        make_alert(rule_id=rule_id)


def test_alert_cannot_claim_collaborative_confirmation_itself():
    with pytest.raises(ValidationError, match="only peer votes"):
        make_alert(assessment="collaboratively_confirmed_threat")


@pytest.mark.parametrize("confidence", [-0.1, 1.01, float("nan"), float("inf")])
def test_alert_confidence_must_be_between_zero_and_one(confidence):
    with pytest.raises(ValidationError, match="confidence"):
        make_alert(confidence=confidence)


def test_alert_evidence_span_must_be_ordered():
    with pytest.raises(ValidationError, match="first_seen is after last_seen"):
        make_alert(first_seen=T0 + timedelta(seconds=1), last_seen=T0)


def test_assessment_levels_are_ordered():
    assert AlertAssessment.OBSERVED.rank < AlertAssessment.LOCALLY_DETECTED.rank < (
        AlertAssessment.COLLABORATIVELY_CONFIRMED.rank
    )


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [
        (None, AlertAssessment.LOCALLY_DETECTED),
        ("confirmed", AlertAssessment.COLLABORATIVELY_CONFIRMED),
        ("rejected", AlertAssessment.LOCALLY_DETECTED),
        ("inconclusive", AlertAssessment.LOCALLY_DETECTED),
        ("pending", AlertAssessment.LOCALLY_DETECTED),
    ],
)
def test_only_a_confirming_tally_makes_an_alert_collaboratively_confirmed(outcome, expected):
    alert = make_alert(assessment="locally_detected_threat")
    tally = None if outcome is None else _tally(alert_id=alert.alert_id, outcome=outcome, confirm_count=2, abstain_count=0)

    assert effective_assessment(alert, tally) is expected


def test_effective_assessment_refuses_a_tally_for_another_alert():
    with pytest.raises(ValueError, match="different alert"):
        effective_assessment(make_alert(), _tally(alert_id="b" * 64))


def test_alert_from_peer_with_unknown_field_is_rejected():
    payload = make_alert().model_dump(mode="json") | {"injected": True}

    with pytest.raises(ValidationError, match="extra"):
        Alert.model_validate(payload)


# --- Vote and VoteTally ---------------------------------------------------------


def test_vote_defaults_and_round_trip():
    vote = make_vote(reason="")

    assert vote.revision == 0
    assert vote.decision is VoteDecision.CONFIRM
    assert Vote.model_validate_json(vote.model_dump_json()) == vote


@pytest.mark.parametrize(
    "change",
    [
        {"decision": "maybe"},
        {"revision": -1},
        {"revision": MAX_VOTE_REVISION + 1},
        {"revision": 10**30},
        {"reason": "x" * 501},
        {"alert_id": "not-a-digest"},
        {"voter_node_id": "FOG 02"},
        {"cast_at": datetime(2026, 11, 28, 14, 5)},
    ],
)
def test_invalid_votes_are_rejected(change):
    with pytest.raises(ValidationError):
        make_vote(**change)


def test_vote_revision_fits_a_sqlite_integer():
    import sqlite3

    vote = make_vote(revision=MAX_VOTE_REVISION)
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE votes (revision INTEGER)")
    db.execute("INSERT INTO votes VALUES (?)", (vote.revision,))

    assert db.execute("SELECT revision FROM votes").fetchone() == (MAX_VOTE_REVISION,)


def _tally(**overrides):
    fields = {
        "alert_id": HEX_A,
        "outcome": "pending",
        "confirm_count": 1,
        "reject_count": 0,
        "abstain_count": 1,
        "eligible_voters": 3,
        "quorum": 2,
        "computed_at": T0,
    }
    return VoteTally(**(fields | overrides))


def test_tally_counts_votes_received():
    tally = _tally()

    assert tally.votes_received == 2
    assert tally.outcome is TallyOutcome.PENDING


def test_tally_cannot_count_more_votes_than_voters():
    with pytest.raises(ValidationError, match="eligible voters"):
        _tally(confirm_count=3, abstain_count=1)


def test_tally_quorum_cannot_exceed_voters():
    with pytest.raises(ValidationError, match="quorum"):
        _tally(quorum=4)


@pytest.mark.parametrize("change", [{"eligible_voters": 0}, {"quorum": 0}, {"reject_count": -1}])
def test_tally_counts_must_be_in_range(change):
    with pytest.raises(ValidationError):
        _tally(**change)


# --- PeerNode and NodeInfo ------------------------------------------------------


def test_peer_parse_ipv4():
    peer = PeerNode.parse("FOG-02@10.8.0.3:8800")

    assert peer == PeerNode(node_id="FOG-02", address="10.8.0.3", port=8800)
    assert peer.base_url == "http://10.8.0.3:8800"


def test_peer_parse_bracketed_ipv6_and_url_brackets():
    peer = PeerNode.parse("FOG-05@[fd00::5]:8800")

    assert peer.address == IPv6Address("fd00::5")
    assert peer.base_url == "http://[fd00::5]:8800"


@pytest.mark.parametrize(
    "spec",
    ["FOG-02", "FOG-02@", "FOG-02@10.8.0.3", "FOG-02@:8800", "FOG-02@fd00::3:8800", "FOG-02@10.8.0.3:x"],
)
def test_peer_parse_rejects_malformed_specs(spec):
    with pytest.raises(ValueError):
        PeerNode.parse(spec)


def test_node_info_defaults_to_unknown_status():
    info = NodeInfo(node_id="FOG-02", address="10.8.0.3", port=8800, is_self=False)

    assert info.status is NodeStatus.UNKNOWN
    assert info.last_seen is None
    assert NodeInfo.model_validate_json(info.model_dump_json()) == info


def test_node_info_last_seen_is_normalised_to_utc():
    info = NodeInfo(
        node_id="FOG-02",
        address="10.8.0.3",
        port=8800,
        is_self=False,
        status="online",
        last_seen="2026-11-28T15:05:00+01:00",
    )

    assert info.last_seen == T0
    assert info.last_seen.tzinfo == UTC
