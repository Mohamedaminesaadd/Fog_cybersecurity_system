"""Local detection tests. All events are synthetic and go through the real normaliser."""

from __future__ import annotations

import itertools
import re
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from fog_agent.detection import DetectionConfig, LocalDetector
from fog_agent.detection.rules import BoundedMap, SlidingWindow, SuspiciousDnsRule, shannon_entropy
from fog_agent.models import AlertAssessment, AlertCategory, Severity
from fog_agent.normalization import normalize_suricata, normalize_zeek

NODE = "FOG-01"
T0 = 1795874700.0  # 2026-11-28T14:05:00Z
NOW = datetime(2026, 11, 28, 15, 0, tzinfo=UTC)
ATTACKER = "203.0.113.10"
OTHER_ATTACKER = "198.51.100.20"
SERVER = "10.8.0.1"
CLIENT = "10.8.0.3"
RESOLVER = "192.0.2.53"
ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"

_seq = itertools.count(1)


# --- Synthetic event builders -------------------------------------------------------


def at(t: float) -> datetime:
    return datetime.fromtimestamp(T0 + t, UTC)


def conn(t, *, src=ATTACKER, sport=None, dst=SERVER, dport=22, state="S0", proto="tcp"):
    return normalize_zeek("conn", {
        "ts": T0 + t, "uid": f"C{next(_seq)}", "id.orig_h": src,
        "id.orig_p": sport if sport is not None else 30000 + next(_seq) % 30000,
        "id.resp_h": dst, "id.resp_p": dport, "proto": proto, "conn_state": state,
    }, NODE)


def flow(t, *, src=ATTACKER, sport, dst=SERVER, dport=22, replied=False):
    return normalize_suricata({
        "timestamp": at(t).isoformat(), "flow_id": next(_seq), "event_type": "flow",
        "src_ip": src, "src_port": sport, "dest_ip": dst, "dest_port": dport, "proto": "TCP",
        "flow": {"pkts_toserver": 1, "pkts_toclient": 3 if replied else 0},
    }, NODE)


def dns(t, query, *, client=CLIENT, txid=None, nx=False):
    return normalize_zeek("dns", {
        "ts": T0 + t, "uid": f"D{next(_seq)}", "id.orig_h": client, "id.orig_p": 50000,
        "id.resp_h": RESOLVER, "id.resp_p": 53, "proto": "udp",
        "trans_id": txid if txid is not None else next(_seq) % 65536, "query": query,
        "rcode": 3 if nx else 0, "rcode_name": "NXDOMAIN" if nx else "NOERROR",
    }, NODE)


def suricata_dns_query(t, name, *, client=CLIENT, txid, v3=False):
    body = ({"version": 3, "type": "request", "id": txid, "queries": [{"rrname": name, "rrtype": "A"}]}
            if v3 else {"type": "query", "id": txid, "rrname": name, "rrtype": "A"})
    return normalize_suricata({
        "timestamp": at(t).isoformat(), "flow_id": next(_seq), "event_type": "dns",
        "src_ip": client, "src_port": 50000, "dest_ip": RESOLVER, "dest_port": 53, "proto": "UDP", "dns": body,
    }, NODE)


def suricata_dns_answer(t, name, *, client=CLIENT, txid, rcode="NXDOMAIN"):
    return normalize_suricata({
        "timestamp": at(t).isoformat(), "flow_id": next(_seq), "event_type": "dns",
        "src_ip": RESOLVER, "src_port": 53, "dest_ip": client, "dest_port": 50000, "proto": "UDP",
        "dns": {"type": "answer", "id": txid, "rrname": name, "rcode": rcode},
    }, NODE)


def ids_alert(t, *, src=ATTACKER, sid=9000001, severity=1):
    return normalize_suricata({
        "timestamp": at(t).isoformat(), "flow_id": next(_seq), "event_type": "alert",
        "src_ip": src, "src_port": 51515, "dest_ip": SERVER, "dest_port": 22, "proto": "TCP",
        "alert": {"signature_id": sid, "signature": f"SYNTHETIC signature {sid}", "severity": severity},
    }, NODE)


def weird(t, *, src=ATTACKER, name="unknown_protocol"):
    return normalize_zeek("weird", {
        "ts": T0 + t, "uid": f"W{next(_seq)}", "id.orig_h": src, "id.orig_p": 40000, "id.resp_h": SERVER,
        "id.resp_p": 80, "name": name, "addl": None, "notice": False, "peer": "zeek", "source": "TCP",
    }, NODE)


def anomaly(t, *, src=ATTACKER, event="decoder.ipv4.trunc_pkt"):
    return normalize_suricata({
        "timestamp": at(t).isoformat(), "flow_id": next(_seq), "event_type": "anomaly",
        "src_ip": src, "src_port": 40000, "dest_ip": SERVER, "dest_port": 80, "proto": "TCP",
        "anomaly": {"type": "decode", "event": event},
    }, NODE)


def notice(t, *, src=ATTACKER, note="Scan::Port_Scan"):
    return normalize_zeek("notice", {
        "ts": T0 + t, "uid": None, "id.orig_h": None, "id.orig_p": None, "id.resp_h": None, "id.resp_p": None,
        "note": note, "msg": "synthetic notice", "src": src, "dst": SERVER, "p": None,
    }, NODE)


def random_label(i: int, length: int = 20) -> str:
    """Deterministic label of distinct characters: entropy log2(length) >= 4 bits."""
    return "".join(ALPHABET[(i + 5 * j) % 36] for j in range(length))


def detector(**config) -> LocalDetector:
    return LocalDetector(NODE, DetectionConfig(**config), clock=lambda: NOW)


def rules_of(alerts):
    return [a.rule_id for a in alerts]


# --- Building blocks ----------------------------------------------------------------


def test_window_keeps_entries_exactly_window_seconds_old():
    window = SlidingWindow(60, 100)
    window.add(0, "a", "e1")
    window.add(60, "b", "e2")
    assert window.distinct == 2  # 60 s apart: still inside

    window.add(60.001, "c", "e3")
    assert window.keys() == ["b", "c"]


def test_window_counts_a_repeated_key_once_and_forgets_it_when_expired():
    window = SlidingWindow(10, 100)
    window.add(0, "k", "e1")
    window.add(1, "k", "e2")
    assert (window.distinct, len(window), window.count("k")) == (1, 2, 2)

    window.add(20, "other", "e3")
    assert window.count("k") == 0 and window.distinct == 1


def test_window_refuses_events_older_than_the_window():
    window = SlidingWindow(60, 100)
    window.add(100, "a", "e1")

    assert window.add(30, "late", "e2") is False
    assert window.add(41, "slightly-late", "e3") is True


def test_window_size_is_capped():
    window = SlidingWindow(60, 3)
    for i in range(5):
        window.add(i, i, f"e{i}")

    assert len(window) == 3 and window.keys() == [2, 3, 4]


def test_bounded_map_forgets_least_recently_used_keys():
    bounded = BoundedMap(2)
    bounded.setdefault("a", list)
    bounded.setdefault("b", list)
    bounded.get("a")
    bounded.setdefault("c", list)

    assert len(bounded) == 2 and bounded.get("b") is None and bounded.get("a") is not None


def test_shannon_entropy():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("ab") == 1.0
    assert shannon_entropy(random_label(0, 16)) == 4.0


# --- Rule 1: repeated connection attempts -------------------------------------------


def test_repeated_connections_threshold_boundary():
    det = detector()
    below = [conn(i) for i in range(19)]

    assert det.process(below) == []
    [alert] = det.process([conn(19)])
    assert alert.rule_id == "repeated_connections"
    assert alert.evidence["attempts"] == 20


def test_attempts_spread_beyond_the_window_do_not_add_up():
    det = detector()

    alerts = det.process([conn(i * 4) for i in range(20)])  # 76 s span, 60 s window

    assert alerts == []


def test_same_connection_reported_by_both_sensors_is_counted_once():
    det = detector()
    events = []
    for i in range(19):
        events += [conn(i, sport=41000 + i), flow(i + 0.2, sport=41000 + i)]

    assert det.process(events) == []  # 38 events, but only 19 connections
    [alert] = det.process([conn(19, sport=41019), flow(19.2, sport=41019)])
    assert alert.evidence["attempts"] == 20
    # Both sensors' events are evidence; the alert fires on the Zeek record of the
    # 20th connection, before its Suricata copy (which then falls in the cooldown).
    assert len(alert.event_ids) == 39


def test_failed_attempts_make_a_local_detection_established_ones_an_observation():
    [failed] = detector().process([conn(i, state="S0") for i in range(20)])
    [established] = detector().process([conn(i, state="SF") for i in range(20)])

    assert (failed.confidence, failed.assessment) == (0.7, AlertAssessment.LOCALLY_DETECTED)
    assert (established.confidence, established.assessment) == (0.5, AlertAssessment.OBSERVED)
    assert failed.evidence["failed_attempts"] == 20 and established.evidence["failed_attempts"] == 0


def test_sources_are_aggregated_separately():
    events = [conn(i, src=ATTACKER) for i in range(10)] + [conn(i, src=OTHER_ATTACKER) for i in range(10)]

    assert detector().process(events) == []


def test_many_connections_to_different_services_do_not_trigger():
    # Ordinary browsing: one established connection to each of 50 web servers.
    browsing = [conn(i * 0.5, src=CLIENT, dst=f"192.0.2.{i + 1}", dport=443, state="SF") for i in range(50)]

    assert detector().process(browsing) == []


def test_cooldown_suppresses_repeats_then_allows_a_new_alert():
    det = detector()
    first = det.process([conn(i) for i in range(20)])
    during = det.process([conn(20 + i) for i in range(60)])  # still attacking, inside the 300 s cooldown
    after = det.process([conn(400 + i) for i in range(20)])

    assert len(first) == 1 and during == [] and len(after) == 1
    assert after[0].alert_id != first[0].alert_id
    assert det.stats.alerts_suppressed > 0


def test_repeated_connection_alert_is_fully_structured():
    events = [conn(i) for i in range(20)]

    [alert] = detector().process(events)

    assert alert.origin_node_id == NODE
    assert alert.category is AlertCategory.REPEATED_CONNECTIONS
    assert alert.severity is Severity.MEDIUM
    assert (str(alert.source_ip), str(alert.destination_ip), alert.destination_port, alert.protocol) == (
        ATTACKER, SERVER, 22, "tcp",
    )
    assert (alert.first_seen, alert.last_seen, alert.created_at) == (at(0), at(19), NOW)
    assert set(alert.event_ids) == {e.event_id for e in events}
    assert alert.evidence["threshold"] == 20 and alert.evidence["window_seconds"] == 60


# --- Rule 2: suspicious DNS ---------------------------------------------------------


def test_name_indicators():
    rule = SuspiciousDnsRule(DetectionConfig().suspicious_dns, DetectionConfig())

    assert rule.name_reason("www.example.test") is None
    assert rule.name_reason("mailserverbackup01.example.test") is None  # long but ordinary
    assert rule.name_reason(f"{random_label(1)}.example.test") == "high_entropy_label"
    assert rule.name_reason("a" * 51 + ".example.test") == "long_label"
    assert rule.name_reason(".".join(["abcdefghij"] * 10) + ".test") == "long_name"


def test_suspicious_names_threshold_boundary():
    det = detector()
    names = [f"{random_label(i)}.tunnel.example.invalid" for i in range(3)]

    assert det.process([dns(0, names[0]), dns(1, names[1])]) == []
    [alert] = det.process([dns(2, names[2])])
    assert alert.rule_id == "suspicious_dns" and str(alert.source_ip) == CLIENT
    assert alert.evidence["indicators"] == {"suspicious_names": 3}
    assert sorted(alert.evidence["sample_names"]) == sorted(names)


def test_nxdomain_burst_threshold_boundary():
    det = detector()
    lookups = [dns(i, f"host{i}.example.test", nx=True) for i in range(10)]

    assert det.process(lookups[:9]) == []
    [alert] = det.process(lookups[9:])
    assert alert.evidence["indicators"] == {"nxdomain_answers": 10}


def test_unique_subdomains_threshold_boundary():
    det = detector()
    lookups = [dns(i, f"s{i}.data.example.test") for i in range(30)]

    assert det.process(lookups[:29]) == []
    [alert] = det.process(lookups[29:])
    assert alert.evidence["indicators"] == {"unique_subdomains": 30}
    assert alert.evidence["parent_domain"] == "example.test"


def test_ordinary_dns_traffic_does_not_trigger():
    names = ["www.example.test", "mail.example.test", "cdn.example.org", "api.example.net", "time.example.com"]
    events = [dns(i, names[i % len(names)]) for i in range(200)]

    assert detector().process(events) == []


def test_long_reverse_dns_lookups_are_ignored():
    ptr = ".".join("0123456789abcdef"[i % 16] for i in range(32)) + ".ip6.arpa"  # 73 characters
    events = [dns(i, ptr.replace("0", "1", i % 2), nx=True) for i in range(40)]

    assert detector().process(events) == []


def test_suricata_v2_and_v3_dns_queries_are_understood():
    v2 = [suricata_dns_query(i, f"{random_label(i)}.example.invalid", txid=i) for i in range(3)]
    v3 = [suricata_dns_query(i, f"{random_label(i + 10)}.example.invalid", txid=100 + i, v3=True) for i in range(3)]

    assert rules_of(detector().process(v2)) == ["suspicious_dns"]
    assert rules_of(detector().process(v3)) == ["suspicious_dns"]


def test_dns_transaction_seen_by_both_sensors_is_counted_once():
    events = []
    for i in range(2):
        name = f"{random_label(i)}.example.invalid"
        events += [dns(i, name, txid=500 + i), suricata_dns_query(i + 0.1, name, txid=500 + i)]

    assert detector().process(events) == []  # 2 distinct names, threshold 3


def test_suricata_answers_are_attributed_to_the_client_not_the_resolver():
    answers = [suricata_dns_answer(i, f"h{i}.example.test", txid=i) for i in range(10)]

    [alert] = detector().process(answers)

    assert str(alert.source_ip) == CLIENT and alert.evidence["indicators"] == {"nxdomain_answers": 10}


# --- Rule 3: high-severity Suricata alerts ------------------------------------------


def test_single_high_severity_alert_is_an_observation():
    [alert] = detector().process([ids_alert(0)])

    assert alert.rule_id == "suricata_high_severity"
    assert alert.category is AlertCategory.IDS_SIGNATURE
    assert alert.severity is Severity.HIGH  # taken from Suricata, not assumed
    assert (alert.assessment, alert.confidence) == (AlertAssessment.OBSERVED, 0.55)
    assert alert.evidence["signature_id"] == 9000001 and alert.evidence["suricata_severity"] == 1


def test_lower_severities_need_explicit_configuration():
    medium = [ids_alert(0, severity=2)]

    assert detector().process(medium) == []
    assert rules_of(detector(suricata_alerts={"min_severity": "medium"}).process(medium)) == ["suricata_high_severity"]


def test_alert_with_unmapped_severity_is_ignored():
    assert detector().process([ids_alert(0, severity=9)]) == []  # normalised severity is None


def test_repeated_signature_escalates_once_during_cooldown():
    det = detector()

    alerts = det.process([ids_alert(t) for t in (0, 10, 20, 30, 40)])

    assert [a.assessment for a in alerts] == [AlertAssessment.OBSERVED, AlertAssessment.LOCALLY_DETECTED]
    assert alerts[1].evidence["hits_same_signature"] == 3
    assert alerts[1].evidence["escalated_from"] == alerts[0].alert_id
    assert det.stats.alerts_suppressed == 3


def test_suricata_rule_is_not_corroborated_by_its_own_input():
    # The event is remembered as a sensor detection before the rules run; it
    # must not count as independent evidence for the alert it triggers.
    [alert] = detector().process([ids_alert(0)])

    assert "correlated_with" not in alert.evidence and alert.confidence == 0.55


# --- Rule 4: unusual traffic patterns -----------------------------------------------


def test_vertical_scan_threshold_boundary():
    det = detector()
    probes = [conn(i, dport=1000 + i) for i in range(15)]

    assert det.process(probes[:14]) == []
    [alert] = det.process(probes[14:])
    assert alert.rule_id == "unusual_traffic" and alert.severity is Severity.MEDIUM
    assert alert.evidence["indicators"] == {"distinct_ports_on_one_host": 15}
    assert str(alert.destination_ip) == SERVER


def test_horizontal_scan_counts_failed_connections_to_distinct_hosts():
    det = detector()
    probes = [conn(i * 0.5, dst=f"10.20.0.{i + 1}", dport=445, state="S0") for i in range(20)]

    assert det.process(probes[:19]) == []
    [alert] = det.process(probes[19:])
    assert alert.evidence["indicators"] == {"hosts_with_failed_connections": 20}


def test_established_connections_to_many_hosts_are_not_a_scan():
    browsing = [conn(i * 0.5, dst=f"10.20.0.{i + 1}", dport=443, state="SF") for i in range(60)]

    assert detector().process(browsing) == []


def test_ports_seen_by_both_sensors_are_counted_once():
    events = []
    for i in range(14):
        events += [conn(i, sport=42000 + i, dport=2000 + i), flow(i + 0.2, sport=42000 + i, dport=2000 + i)]

    assert detector().process(events) == []


def test_anomaly_burst_threshold_boundary_with_both_sensors():
    det = detector()
    events = [weird(i) if i % 2 else anomaly(i) for i in range(20)]

    assert det.process(events[:19]) == []
    [alert] = det.process(events[19:])
    assert alert.evidence["indicators"] == {"protocol_anomalies": 20}
    assert alert.severity is Severity.LOW


def test_checksum_errors_from_nic_offloading_are_ignored():
    events = [weird(i, name="bad_TCP_checksum") for i in range(50)]

    assert detector().process(events) == []


# --- Correlation, allowlist and engine behaviour ------------------------------------


def test_findings_from_different_rules_corroborate_each_other():
    det = detector()
    scan = det.process([conn(i, dport=1000 + i) for i in range(15)])
    brute = det.process([conn(20 + i, dport=22) for i in range(20)])

    assert rules_of(scan) == ["unusual_traffic"] and rules_of(brute) == ["repeated_connections"]
    alert = brute[0]
    assert alert.confidence == 0.85 and alert.assessment is AlertAssessment.LOCALLY_DETECTED
    assert alert.evidence["correlated_with"] == {"rule:unusual_traffic": []}
    assert alert.evidence["related_alert_ids"] == [scan[0].alert_id]
    assert "Corroborated by: rule:unusual_traffic." in alert.description


def test_zeek_notice_corroborates_a_finding():
    [alert] = detector().process([notice(0)] + [conn(1 + i, state="SF") for i in range(20)])

    assert alert.confidence == 0.65  # 0.5 + one corroborating indicator
    assert alert.evidence["correlated_with"] == {"zeek_notice": ["Scan::Port_Scan"]}


def test_corroboration_outside_the_correlation_window_is_ignored():
    [alert] = detector().process([notice(0)] + [conn(1000 + i, state="SF") for i in range(20)])

    assert alert.confidence == 0.5 and "correlated_with" not in alert.evidence


def test_allowlisted_sources_are_never_alerted_on():
    det = detector(allowlist=["203.0.113.0/24"])

    alerts = det.process([conn(i) for i in range(30)] + [ids_alert(40)] + [conn(50 + i, dport=1000 + i) for i in range(20)])

    assert alerts == []
    assert det.stats.allowlisted_events > 0


def test_disabled_rules_do_not_run():
    det = detector(repeated_connections={"enabled": False})

    assert det.process([conn(i) for i in range(30)]) == []
    assert "repeated_connections" not in [rule.rule_id for rule in det.rules]


def _mixed_scenario():
    events = [conn(i, dport=1000 + i) for i in range(15)]  # vertical scan
    events += [conn(20 + i) for i in range(20)]  # brute force
    events += [dns(40 + i, f"{random_label(i)}.tunnel.example.invalid") for i in range(3)]
    events += [ids_alert(50 + 10 * i) for i in range(3)]  # escalating IDS alert
    events += [weird(80 + i, src=OTHER_ATTACKER) for i in range(20)]
    return events


def test_alerts_never_claim_confirmation():
    alerts = detector().process(_mixed_scenario())

    assert len(alerts) >= 5
    forbidden = re.compile(r"(?i)((?<!not a )\bconfirmed attack|attack confirmed|is compromised|\bbreach|definitely)")
    for alert in alerts:
        assert alert.assessment is not AlertAssessment.COLLABORATIVELY_CONFIRMED
        assert not forbidden.search(alert.title) and not forbidden.search(alert.description)
        assert "not a confirmed attack" in alert.description or "not proof of compromise" in alert.description


def test_replaying_the_same_events_reproduces_the_same_alert_ids():
    first = LocalDetector(NODE, clock=lambda: NOW).process(_mixed_scenario_fixed())
    second = LocalDetector(NODE, clock=lambda: datetime(2027, 1, 1, tzinfo=UTC)).process(_mixed_scenario_fixed())

    assert [a.alert_id for a in first] == [a.alert_id for a in second]
    assert first[0].created_at != second[0].created_at  # only the detection time differs


_FIXED: list = []


def _mixed_scenario_fixed():
    # Built once, so both runs see byte-identical events.
    if not _FIXED:
        _FIXED.extend(_mixed_scenario())
    return list(_FIXED)


def test_alert_evidence_references_only_input_events():
    events = _mixed_scenario()
    known = {e.event_id for e in events}

    for alert in detector().process(events):
        assert alert.event_ids and set(alert.event_ids) <= known
        assert alert.first_seen <= alert.last_seen


def test_memory_stays_bounded_under_many_spoofed_sources():
    det = detector(max_tracked_keys=100)

    det.process([conn(i * 0.01, src=f"198.18.{i // 256}.{i % 256}") for i in range(3000)])

    repeated = det.rules[0]
    assert len(repeated._attempts) <= 100 and len(det._cooldowns) <= 100


# --- Configuration ------------------------------------------------------------------


@pytest.mark.parametrize(
    "config",
    [
        {"repeated_connections": {"threshold": 1}},
        {"repeated_connections": {"window_seconds": 0}},
        {"suspicious_dns": {"nxdomain_threshold": 0}},
        {"unusual_traffic": {"unknown_option": 1}},
        {"allowlist": ["10.0.0.1/8"]},  # host bits set: probably a typo
        {"max_window_entries": 10, "repeated_connections": {"threshold": 20}},
        {"correlation": {"max_confidence": 1.5}},
    ],
)
def test_invalid_detection_configuration_is_rejected(config):
    with pytest.raises(ValidationError):
        DetectionConfig(**config)


def test_thresholds_are_configurable():
    det = detector(repeated_connections={"threshold": 5, "window_seconds": 10})

    assert rules_of(det.process([conn(i) for i in range(5)])) == ["repeated_connections"]


def test_detector_from_settings_with_environment_overrides(settings_from_env):
    settings = settings_from_env(
        DETECTION__REPEATED_CONNECTIONS__THRESHOLD="5",
        DETECTION__ALLOWLIST='["192.0.2.0/24"]',
    )

    det = LocalDetector.from_settings(settings)

    assert det.config.repeated_connections.threshold == 5
    assert det.config.repeated_connections.window_seconds == 60  # untouched default
    assert [str(n) for n in det.config.allowlist] == ["192.0.2.0/24"]


@pytest.mark.parametrize("node_id", ["", "FOG 01"])
def test_detector_requires_a_valid_node_id(node_id):
    with pytest.raises(ValueError, match="invalid node id"):
        LocalDetector(node_id)
