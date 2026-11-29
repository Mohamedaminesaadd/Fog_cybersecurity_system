"""How a node decides its vote on a peer's alert (``LocalEvidenceEvaluator``).

The voter is FOG-03; the alerts come from FOG-01. Every event here is
synthetic (documentation address ranges, invented records), shaped like the
normalised Zeek and Suricata records the detection rules read.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from typing import Any

import pytest

from fog_agent.detection import DetectionConfig
from fog_agent.models import Alert, SecurityEvent, VoteDecision, compute_alert_id
from fog_agent.models.votes import MAX_EVIDENCE_REFERENCES, Vote
from fog_agent.storage import AlertRepository, Database, EventRepository
from fog_agent.voting import LocalEvidenceEvaluator
from fog_agent.voting.evidence import EvidenceThresholds
from tests.factories import make_alert, make_event

NOW = datetime(2026, 11, 28, 15, 0, tzinfo=UTC)
ATTACKER = "198.51.100.23"
FOG3 = "10.8.0.4"  # a host FOG-03 watches
RESOLVER = "192.0.2.53"
ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"

CONFIRM, REJECT, ABSTAIN = VoteDecision.CONFIRM, VoteDecision.REJECT, VoteDecision.ABSTAIN


@pytest.fixture
async def db(tmp_path):
    async with await Database.open(tmp_path / "fog-03.db", "FOG-03") as database:
        yield database


async def store(db: Database, *events: SecurityEvent) -> None:
    await EventRepository(db).add_many(list(events))


def peer_alert(category: str = "repeated_connections", *, n: int = 1, source: str | None = ATTACKER,
               at: datetime = NOW, evidence: dict[str, Any] | None = None, **fields: Any) -> Alert:
    """An alert FOG-01 raised on ``source``; its evidence span is the minute before ``at``."""
    rule = {"repeated_connections": "repeated_connections", "suspicious_dns": "suspicious_dns",
            "ids_signature": "suricata_high_severity", "traffic_anomaly": "unusual_traffic"}.get(category, category)
    return make_alert(alert_id=compute_alert_id("FOG-01", rule, f"{source}|{n}"), rule_id=rule, category=category,
                      source_ip=source, created_at=at, first_seen=at - timedelta(minutes=1), last_seen=at,
                      evidence=evidence if evidence is not None else {}, **fields)


def own_alert(category: str, *, n: int = 1, source: str = ATTACKER, at: datetime = NOW) -> Alert:
    """An alert FOG-03 raised itself."""
    return peer_alert(category, n=n, source=source, at=at).model_copy(update={
        "alert_id": compute_alert_id("FOG-03", category, f"{source}|{n}"), "origin_node_id": "FOG-03"})


# --- Synthetic FOG-03 events --------------------------------------------------------


def conn(n: int, *, at: datetime = NOW, source: str = ATTACKER, dst: str = FOG3, port: int = 22,
         state: str = "SF", protocol: str = "tcp") -> SecurityEvent:
    """A Zeek conn.log record; ``state`` REJ/S0/... means no session was established."""
    return make_event(node_id="FOG-03", timestamp=at, source="zeek", event_type="zeek.conn", severity=None,
                      source_ip=source, destination_ip=dst, source_port=40000 + n, destination_port=port,
                      protocol=protocol, raw_event={"uid": f"C{n:04d}", "id.orig_h": source, "id.resp_h": dst,
                                                    "id.resp_p": port, "proto": protocol, "conn_state": state})


def notice(n: int, note: str, *, at: datetime = NOW, source: str = ATTACKER) -> SecurityEvent:
    return make_event(node_id="FOG-03", timestamp=at, source="zeek", event_type="zeek.notice", severity=None,
                      source_ip=source, destination_ip=FOG3, source_port=None, destination_port=None,
                      protocol=None, raw_event={"n": n, "note": note, "msg": "synthetic notice", "src": source})


def suricata_alert(n: int, sid: int, *, severity: str = "high", at: datetime = NOW,
                   source: str = ATTACKER) -> SecurityEvent:
    number = {"high": 1, "medium": 2, "low": 3}[severity]
    return make_event(node_id="FOG-03", timestamp=at, source_ip=source, destination_ip=FOG3, severity=severity,
                      source_port=50000 + n, raw_event={"n": n, "event_type": "alert", "alert": {
                          "signature_id": sid, "signature": f"SYNTHETIC signature {sid}", "severity": number}})


def dns_query(n: int, name: str, *, at: datetime = NOW, source: str = ATTACKER,
              rcode: str = "NOERROR") -> SecurityEvent:
    """A Zeek dns.log record: the originator is the client."""
    return make_event(node_id="FOG-03", timestamp=at, source="zeek", event_type="zeek.dns", severity=None,
                      source_ip=source, destination_ip=RESOLVER, source_port=30000 + n, destination_port=53,
                      protocol="udp", raw_event={"uid": f"D{n:04d}", "query": name, "trans_id": n,
                                                 "rcode_name": rcode})


def dns_answer(n: int, name: str, *, at: datetime = NOW, client: str = ATTACKER,
               rcode: str = "NXDOMAIN") -> SecurityEvent:
    """A Suricata DNS answer: the resolver is the source, the client the destination."""
    return make_event(node_id="FOG-03", timestamp=at, source="suricata", event_type="suricata.dns", severity=None,
                      source_ip=RESOLVER, destination_ip=client, source_port=53, destination_port=30000 + n,
                      protocol="udp", raw_event={"n": n, "event_type": "dns", "dns": {
                          "type": "answer", "id": n, "rrname": name, "rcode": rcode}})


def weird(n: int, name: str, *, at: datetime = NOW, source: str = ATTACKER) -> SecurityEvent:
    return make_event(node_id="FOG-03", timestamp=at, source="zeek", event_type="zeek.weird", severity=None,
                      source_ip=source, destination_ip=FOG3, raw_event={"uid": f"W{n:04d}", "name": name})


def random_name(n: int) -> str:
    """A 20-character label of distinct characters (entropy 4.32 bits/char): flagged by the DNS name test."""
    return ALPHABET[n % 16: n % 16 + 20] + ".example.test"


def failed_ssh(count: int, *, start: int = 0, at: datetime = NOW, source: str = ATTACKER) -> list[SecurityEvent]:
    return [conn(start + i, at=at - timedelta(seconds=i), source=source, state="REJ") for i in range(count)]


async def vote(db: Database, alert: Alert, **options: Any):
    return await LocalEvidenceEvaluator(db, **options).evaluate(alert)


# --- 1. Allowlist ---------------------------------------------------------------------


async def test_allowlisted_source_is_rejected_even_with_local_evidence(db):
    await store(db, *failed_ssh(10), notice(1, "SSH::Password_Guessing"))

    decision, evidence = await vote(db, peer_alert(), allowlist=[ip_network("198.51.100.0/24")])

    assert decision is REJECT and "allowlist (198.51.100.0/24)" in evidence.summary
    assert (await vote(db, peer_alert(), allowlist=[ip_network("2001:db8::/32")]))[0] is CONFIRM  # not listed


# --- 2. Strong independent evidence ---------------------------------------------------


async def test_independent_relevant_indicators_confirm(db):
    failed = failed_ssh(6)
    guessing = notice(1, "SSH::Password_Guessing")
    await store(db, *failed, guessing, conn(99, port=443))  # plus one ordinary connection

    decision, evidence = await vote(db, peer_alert())

    assert decision is CONFIRM
    assert "6 failed connection(s) to port 22/tcp" in evidence.summary and "SSH::Password_Guessing" in evidence.summary
    assert set(evidence.related_event_ids) == {e.event_id for e in [*failed, guessing]}
    assert evidence.related_alert_ids == () and evidence.observed_events == 8


async def test_ids_signature_alert_confirmed_by_the_same_signature_and_a_notice(db):
    alert = peer_alert("ids_signature", evidence={"signature_id": 9000001, "signature": "SYNTHETIC"})
    await store(db, suricata_alert(1, 9000001, severity="low"))

    single = await vote(db, alert)
    await store(db, notice(2, "Scan::Port_Scan"))
    decision, evidence = await vote(db, alert)

    assert single[0] is ABSTAIN and "only one indicator" in single[1].summary
    assert decision is CONFIRM and "same signature (sid 9000001)" in evidence.summary


async def test_dns_indicators_from_both_sensors_confirm_a_dns_alert(db):
    names = [random_name(n) for n in range(3)]
    await store(db, *[dns_query(n, name) for n, name in enumerate(names)],
                *[dns_answer(10 + n, f"nx{n}.example.test") for n in range(5)])  # answers: client is destination

    decision, evidence = await vote(db, peer_alert("suspicious_dns", destination_ip=None, destination_port=None,
                                                   protocol=None))

    assert decision is CONFIRM
    assert "3 suspicious query name(s)" in evidence.summary and "5 NXDOMAIN answer(s)" in evidence.summary


# --- 3. Related local alert -----------------------------------------------------------


async def test_related_local_alert_confirms(db):
    mine = own_alert("repeated_connections", at=NOW - timedelta(minutes=5))
    await AlertRepository(db).add(mine)

    decision, evidence = await vote(db, peer_alert())

    assert decision is CONFIRM and evidence.related_alert_ids == (mine.alert_id,)
    assert "alert(s) of its own" in evidence.summary and "same kind (repeated_connections" in evidence.summary


# --- 4. Traffic without suspicious indicators -----------------------------------------


async def test_ordinary_traffic_abstains_however_much_of_it(db):
    ordinary = [conn(n, at=NOW - timedelta(seconds=n), port=22 if n % 2 else 443) for n in range(400)]
    await store(db, *ordinary, weird(1, "bad_TCP_checksum"), suricata_alert(2, 2100498, severity="low"))

    decision, evidence = await vote(db, peer_alert())

    assert decision is ABSTAIN  # 400 established connections are volume, not evidence
    assert "no suspicious indicator" in evidence.summary and "does not show the alert is wrong" in evidence.summary
    assert evidence.observed_events == 402 and len(evidence.related_event_ids) == 10


# --- 5. No local traffic --------------------------------------------------------------


async def test_no_local_traffic_abstains(db):
    await store(db, *failed_ssh(10, source="192.0.2.77"), notice(1, "SSH::Password_Guessing", source="192.0.2.77"))

    decision, evidence = await vote(db, peer_alert())

    assert decision is ABSTAIN and "saw no traffic from 198.51.100.23" in evidence.summary
    assert evidence.observed_events == 0 and evidence.related_event_ids == ()


# --- 6. Missing source ----------------------------------------------------------------


async def test_missing_source_abstains(db):
    await store(db, *failed_ssh(10))

    decision, evidence = await vote(db, peer_alert(source=None))

    assert decision is ABSTAIN and "no source address" in evidence.summary


# --- 7. Weak or ambiguous evidence ----------------------------------------------------


@pytest.mark.parametrize(("events", "expected"), [
    pytest.param(lambda s: failed_ssh(4, source=s), "no suspicious indicator", id="below-threshold"),
    pytest.param(lambda s: failed_ssh(8, source=s), "only one indicator", id="one-relevant-indicator"),
    pytest.param(lambda s: [notice(1, "Scan::Port_Scan", source=s)], "not about repeated_connections",
                 id="notice-only"),
    pytest.param(lambda s: [notice(1, "Scan::Port_Scan", source=s), suricata_alert(2, 7, severity="medium", source=s)],
                 "not about repeated_connections", id="two-unrelated-indicators"),
    pytest.param(lambda s: [*[conn(n, source=s, port=3389, state="REJ") for n in range(8)],
                            notice(9, "Scan::Port_Scan", source=s)],
                 "not about repeated_connections", id="failures-on-another-service"),
])
async def test_weak_or_ambiguous_evidence_abstains(db, events, expected):
    await store(db, *events(ATTACKER))

    decision, evidence = await vote(db, peer_alert())

    assert decision is ABSTAIN and expected in evidence.summary


async def test_one_relevant_indicator_never_confirms_alone():
    with pytest.raises(ValueError, match="at least 2"):
        EvidenceThresholds(indicators_to_confirm=1)


# --- 8. Reliable false-positive evidence ----------------------------------------------


REVERSE = ["4.3.2.1.in-addr.arpa", "9.8.7.6.in-addr.arpa", "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.ip6.arpa"]


async def test_alert_flagging_only_reverse_dns_names_is_rejected(db):
    alert = peer_alert("suspicious_dns", evidence={"indicators": {"suspicious_names": 3}, "sample_names": REVERSE})

    decision, evidence = await vote(db, alert)

    assert decision is REJECT and "in-addr.arpa, ip6.arpa" in evidence.summary
    assert "known false positive" in evidence.summary and evidence.related_event_ids == ()


@pytest.mark.parametrize("evidence", [
    pytest.param({"indicators": {"suspicious_names": 3}, "sample_names": [*REVERSE[:2], random_name(1)]},
                 id="one-name-is-not-reverse-dns"),
    pytest.param({"indicators": {"suspicious_names": 9}, "sample_names": [f"{n}.1.2.3.in-addr.arpa" for n in range(5)]},
                 id="sample-list-truncated"),
    pytest.param({"indicators": {"suspicious_names": 3, "nxdomain_answers": 12}, "sample_names": REVERSE},
                 id="other-dns-indicators-too"),
    pytest.param({"sample_names": REVERSE}, id="no-indicators"),
])
async def test_incomplete_false_positive_evidence_is_not_a_rejection(db, evidence):
    decision, _ = await vote(db, peer_alert("suspicious_dns", evidence=evidence))

    assert decision is ABSTAIN


async def test_false_positive_check_follows_the_configured_suffixes(db):
    alert = peer_alert("suspicious_dns", evidence={"indicators": {"suspicious_names": 3}, "sample_names": REVERSE})
    no_suffixes = DetectionConfig(suspicious_dns={"ignored_suffixes": ()})

    assert (await vote(db, alert, detection=no_suffixes))[0] is ABSTAIN


# --- 9. Different categories are not equivalent ---------------------------------------


async def test_local_alert_of_another_category_does_not_confirm(db):
    dns = own_alert("suspicious_dns")
    await AlertRepository(db).add(dns)

    decision, evidence = await vote(db, peer_alert("repeated_connections"))

    assert decision is ABSTAIN and "not about repeated_connections" in evidence.summary
    assert evidence.related_alert_ids == (dns.alert_id,)  # still shown, as what was examined


async def test_dns_evidence_does_not_confirm_a_connection_alert(db):
    await store(db, *[dns_query(n, random_name(n)) for n in range(3)],
                *[dns_answer(10 + n, f"nx{n}.example.test") for n in range(5)])

    connections = await vote(db, peer_alert("repeated_connections"))
    dns = await vote(db, peer_alert("suspicious_dns", n=2))

    assert connections[0] is ABSTAIN and dns[0] is CONFIRM


async def test_other_category_alert_supports_relevant_evidence(db):
    # Justified support: failed SSH connections (the reported activity) plus a local
    # scan detection on the same source, the local detector's own notion of corroboration.
    scan = own_alert("traffic_anomaly")
    await AlertRepository(db).add(scan)
    await store(db, *failed_ssh(6))

    decision, evidence = await vote(db, peer_alert())

    assert decision is CONFIRM and evidence.related_alert_ids == (scan.alert_id,)


async def test_anomaly_alert_is_checked_against_what_it_claims(db):
    probing = [conn(n, port=1000 + n, state="REJ") for n in range(8)]  # vertical scan of one host
    await store(db, *probing, notice(99, "Scan::Port_Scan"))

    scan_claim = peer_alert("traffic_anomaly", evidence={"indicators": {"distinct_ports_on_one_host": 30}})
    anomaly_claim = peer_alert("traffic_anomaly", n=2, evidence={"indicators": {"protocol_anomalies": 25}})

    assert (await vote(db, scan_claim))[0] is CONFIRM
    assert (await vote(db, anomaly_claim))[0] is ABSTAIN  # scanning does not show malformed traffic


async def test_ignored_anomalies_are_not_indicators(db):
    await store(db, *[weird(n, "bad_TCP_checksum") for n in range(10)], notice(99, "Weird::Activity"))
    claim = {"indicators": {"protocol_anomalies": 25}}

    checksums = await vote(db, peer_alert("traffic_anomaly", evidence=claim))
    await store(db, *[weird(20 + n, "inappropriate_FIN") for n in range(5)])
    malformed = await vote(db, peer_alert("traffic_anomaly", evidence=claim))

    assert checksums[0] is ABSTAIN and malformed[0] is CONFIRM
    assert "5 protocol anomaly(ies) (inappropriate_FIN)" in malformed[1].summary


# --- 10. Evidence window --------------------------------------------------------------


async def test_events_and_alerts_outside_the_window_are_ignored(db):
    # The alert covers 14:59-15:00; the 900 s window extends it to 14:44-15:15.
    before, after = NOW - timedelta(minutes=16, seconds=1), NOW + timedelta(minutes=15, seconds=1)
    late, edge = "192.0.2.80", "192.0.2.81"
    mine = own_alert("repeated_connections", at=before)
    await AlertRepository(db).add(mine)
    await store(db, *failed_ssh(10, at=before), notice(1, "SSH::Password_Guessing", at=before),
                *failed_ssh(10, start=20, at=after + timedelta(seconds=10), source=late),
                notice(2, "SSH::Password_Guessing", at=after, source=late),
                *[conn(40 + i, at=NOW - timedelta(minutes=16) + timedelta(seconds=i), source=edge, state="REJ")
                  for i in range(6)],
                notice(3, "SSH::Password_Guessing", at=NOW - timedelta(minutes=16), source=edge))

    too_early = await vote(db, peer_alert())
    too_late = await vote(db, peer_alert(source=late))
    on_the_edge = await vote(db, peer_alert(source=edge))  # exactly first_seen - 900 s counts
    earlier_alert = peer_alert(n=2, at=NOW - timedelta(minutes=10))  # the same evidence is now in range...
    default_window = await vote(db, earlier_alert)
    narrow_window = await vote(db, earlier_alert, window_seconds=60)  # ...unless the window is narrowed

    assert too_early[0] is ABSTAIN and "saw no traffic" in too_early[1].summary
    assert too_late[0] is ABSTAIN and "saw no traffic" in too_late[1].summary
    assert on_the_edge[0] is CONFIRM and len(on_the_edge[1].related_event_ids) == 7
    assert default_window[0] is CONFIRM and default_window[1].related_alert_ids == (mine.alert_id,)
    assert narrow_window[0] is ABSTAIN and "saw no traffic" in narrow_window[1].summary


# --- Explainability and protocol limits -----------------------------------------------


async def test_evidence_stays_within_the_vote_limits(db):
    await store(db, *failed_ssh(60), *[notice(100 + n, f"SSH::Password_Guessing{n}") for n in range(30)],
                *[suricata_alert(200 + n, 3000 + n, severity="medium") for n in range(30)])
    for n in range(25):
        await AlertRepository(db).add(own_alert("traffic_anomaly", n=n))

    decision, evidence = await vote(db, peer_alert(), max_references=50)

    assert decision is CONFIRM and len(evidence.summary) <= 500
    assert len(evidence.related_event_ids) == MAX_EVIDENCE_REFERENCES  # capped by the protocol
    assert len(evidence.related_alert_ids) == MAX_EVIDENCE_REFERENCES
    kinds = {"conn": 0, "notice": 0, "alert": 0}
    stored = {e.event_id: e.event_type for e in await EventRepository(db).query(limit=1000)}
    for event_id in evidence.related_event_ids:
        kinds[{"zeek.conn": "conn", "zeek.notice": "notice", "suricata.alert": "alert"}[stored[event_id]]] += 1
    assert min(kinds.values()) >= 6  # every indicator is represented, not only the first
    # The evidence fits a protocol vote unchanged.
    Vote.create(alert_id="a" * 64, round=1, voter_node_id="FOG-03", decision=decision, evidence=evidence,
                timestamp=NOW)
