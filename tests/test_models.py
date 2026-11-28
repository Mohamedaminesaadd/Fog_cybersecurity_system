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
    RoundResult,
    RoundStatus,
    TallyOutcome,
    Vote,
    VoteDecision,
    VotingRound,
    compute_alert_id,
    compute_event_id,
    compute_round_id,
    effective_assessment,
    stable_hash,
)
from fog_agent.models.alerts import MAX_EVENT_REFERENCES, MAX_EVIDENCE_BYTES
from fog_agent.models.votes import MAX_EVIDENCE_REFERENCES as MAX_VOTE_REFERENCES
from fog_agent.models.votes import MAX_ROUND_NUMBER
from tests.factories import SYNTHETIC_SURICATA_ALERT, T0, make_alert, make_event, make_round, make_vote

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
    ("status", "outcome", "expected"),
    [
        (None, None, AlertAssessment.LOCALLY_DETECTED),
        ("final", "confirmed", AlertAssessment.COLLABORATIVELY_CONFIRMED),
        ("final", "rejected", AlertAssessment.LOCALLY_DETECTED),
        ("final", "inconclusive", AlertAssessment.LOCALLY_DETECTED),
        # Not final yet: even a unanimous confirmation so far does not upgrade the alert.
        ("provisional", "confirmed", AlertAssessment.LOCALLY_DETECTED),
        ("quorum_reached", "confirmed", AlertAssessment.LOCALLY_DETECTED),
        ("insufficient_participation", None, AlertAssessment.LOCALLY_DETECTED),
    ],
)
def test_only_a_final_confirming_round_makes_an_alert_collaboratively_confirmed(status, outcome, expected):
    alert = make_alert(assessment="locally_detected_threat")
    result = None if status is None else _result(alert_id=alert.alert_id, status=status, outcome=outcome)

    assert effective_assessment(alert, result) is expected


def test_effective_assessment_refuses_a_result_for_another_alert():
    with pytest.raises(ValueError, match="different alert"):
        effective_assessment(make_alert(), _result(alert_id="b" * 64))


def test_alert_from_peer_with_unknown_field_is_rejected():
    payload = make_alert().model_dump(mode="json") | {"injected": True}

    with pytest.raises(ValidationError, match="extra"):
        Alert.model_validate(payload)


# --- Votes, rounds and results ---------------------------------------------------


def test_vote_defaults_and_round_trip():
    vote = make_vote()

    assert (vote.protocol_version, vote.round, vote.decision) == (1, 1, VoteDecision.CONFIRM)
    assert vote.round_id == compute_round_id(vote.alert_id, 1)
    assert Vote.model_validate_json(vote.model_dump_json()) == vote


def test_vote_id_is_pinned():
    # Nodes recognise duplicates by vote_id, so every node must compute the same
    # value for the same vote. Changing it breaks compatibility between versions.
    vote = make_vote(alert_id=HEX_A, evidence={})

    assert vote.vote_id == "cb20056830bf24820947336867cb313313b32fe1b0df5729dd744034232c0009"
    assert compute_round_id(HEX_A, 1) == "89e6c184b7b86c2d8f354db108eb6ab17536bfc30af0cdd236f1f42ad03e710c"


def test_vote_id_identifies_the_content():
    vote = make_vote()

    assert make_vote().vote_id == vote.vote_id  # a re-sent copy is recognisably the same vote
    for change in ({"decision": "reject"}, {"round": 2}, {"timestamp": T0 + timedelta(seconds=1)},
                   {"evidence": {"summary": "other"}}, {"voter_node_id": "FOG-03"}):
        assert make_vote(**change).vote_id != vote.vote_id


def test_vote_whose_id_does_not_match_its_content_is_rejected():
    tampered = make_vote().model_dump(mode="json") | {"decision": "reject"}

    with pytest.raises(ValidationError, match="vote_id does not match"):
        Vote.model_validate(tampered)


def test_vote_from_another_protocol_version_is_rejected():
    payload = make_vote().model_dump(mode="json") | {"protocol_version": 2}

    with pytest.raises(ValidationError, match="unsupported voting protocol version 2"):
        Vote.model_validate(payload)


@pytest.mark.parametrize(
    "change",
    [
        {"decision": "maybe"},
        {"decision": "CONFIRMED"},
        {"round": 0},
        {"round": MAX_ROUND_NUMBER + 1},
        {"round": "1"},
        {"alert_id": "not-a-digest"},
        {"voter_node_id": "FOG 02"},
        {"timestamp": datetime(2026, 11, 28, 14, 5)},
        {"evidence": {"summary": "x" * 501}},
        {"evidence": {"related_alert_ids": [HEX_A] * (MAX_VOTE_REFERENCES + 1)}},
        {"evidence": {"observed_events": -1}},
        {"evidence": {"injected": True}},
    ],
)
def test_invalid_votes_are_rejected(change):
    with pytest.raises(ValidationError):
        make_vote(**change)


def test_vote_message_must_carry_its_id():
    payload = make_vote().model_dump(mode="json")
    del payload["vote_id"]

    with pytest.raises(ValidationError, match="vote_id"):
        Vote.model_validate(payload)


def test_round_defaults_and_identifier():
    round_ = make_round()

    assert (round_.protocol_version, round_.round, round_.duration_seconds) == (1, 1, 300.0)
    assert round_.round_id == compute_round_id(round_.alert_id, 1) == make_vote().round_id
    assert VotingRound.model_validate_json(round_.model_dump_json()) == round_


def test_round_id_does_not_depend_on_who_opened_it():
    assert make_round(initiator_node_id="FOG-03").round_id == make_round().round_id
    assert make_round(round=2).round_id != make_round().round_id


@pytest.mark.parametrize(
    "change",
    [
        {"closes_at": T0},
        {"closes_at": T0 - timedelta(seconds=1)},
        {"protocol_version": 0},
        {"round": 0},
        {"origin_node_id": ""},
        {"opened_at": datetime(2026, 11, 28, 14, 5)},
    ],
)
def test_invalid_rounds_are_rejected(change):
    with pytest.raises(ValidationError):
        make_round(**change)


def _result(**overrides):
    fields = {
        "round_id": compute_round_id(HEX_A, 1),
        "alert_id": HEX_A,
        "round": 1,
        "origin_node_id": "FOG-01",
        "initiator_node_id": "FOG-01",
        "computed_by": "FOG-02",
        "status": "final",
        "outcome": "confirmed",
        "confirm_count": 1,
        "reject_count": 0,
        "abstain_count": 1,
        "eligible_voters": ("FOG-02", "FOG-03"),
        "quorum": 2,
        "voters": ("FOG-02", "FOG-03"),
        "opened_at": T0,
        "closes_at": T0 + timedelta(minutes=5),
        "closed_at": T0 + timedelta(minutes=1),
        "computed_at": T0 + timedelta(minutes=1),
    }
    status = overrides.get("status", fields["status"])
    if status in ("provisional", "quorum_reached"):
        fields["closed_at"] = None
    if status == "insufficient_participation":
        fields |= {"outcome": None, "confirm_count": 1, "abstain_count": 0, "voters": ("FOG-02",)}
    return RoundResult(**(fields | overrides))


def test_result_reports_missing_voters_and_final_outcome():
    result = _result(status="provisional", outcome="confirmed", confirm_count=1, abstain_count=0, voters=("FOG-02",))

    assert result.missing_voters == ("FOG-03",)
    assert result.votes_counted == 1
    assert result.final_outcome is None  # not final yet
    assert _result().final_outcome is TallyOutcome.CONFIRMED
    assert RoundStatus.FINAL.is_closed and not RoundStatus.QUORUM_REACHED.is_closed


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"quorum": 3}, "exceeds"),
        ({"voters": ("FOG-02", "FOG-04")}, "eligible voters"),
        ({"confirm_count": 2}, "do not match"),
        ({"eligible_voters": ()}, "at least one"),
        ({"outcome": None}, "outcome must be empty"),
        ({"status": "insufficient_participation", "outcome": "confirmed"}, "outcome must be empty"),
        ({"closed_at": None}, "closed_at"),
        ({"status": "provisional", "closed_at": T0}, "closed_at"),
        ({"eligible_voters": ("FOG-01", "FOG-02", "FOG-03")}, "origin"),
        ({"excluded_voters": ("FOG-02",)}, "both counted and excluded"),
    ],
)
def test_inconsistent_results_are_rejected(change, message):
    with pytest.raises(ValidationError, match=message):
        _result(**change)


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
