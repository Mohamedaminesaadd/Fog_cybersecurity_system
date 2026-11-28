"""Event normaliser tests, on synthetic Suricata and Zeek records only."""

from __future__ import annotations

import copy
import dataclasses
import shutil
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path

import pytest

from fog_agent.collectors import SuricataCollector, ZeekCollector
from fog_agent.collectors.base import SourceRecord
from fog_agent.models.common import Severity
from fog_agent.models.events import EventSource
from fog_agent.normalization import (
    SURICATA_MAPPING,
    ZEEK_MAPPINGS,
    EventNormalizer,
    NormalizationError,
    normalize_suricata,
    normalize_zeek,
    parse_timestamp,
)
from fog_agent.normalization import event_normalizer as module

FIXTURES = Path(__file__).parent / "fixtures"
T0 = datetime(2026, 11, 28, 14, 5, tzinfo=UTC)
NODE = "FOG-01"

ALERT = {
    "timestamp": "2026-11-28T14:05:00.000000+0000",
    "flow_id": 1111111111111111,
    "event_type": "alert",
    "src_ip": "203.0.113.10",
    "src_port": 51515,
    "dest_ip": "10.8.0.1",
    "dest_port": 22,
    "proto": "TCP",
    "alert": {"signature_id": 9000001, "signature": "SYNTHETIC test signature", "severity": 1},
}

CONN = {
    "ts": 1795874700.0,
    "uid": "CSynthA",
    "id.orig_h": "203.0.113.10",
    "id.orig_p": 51515,
    "id.resp_h": "10.8.0.1",
    "id.resp_p": 22,
    "proto": "tcp",
    "service": "ssh",
}


def with_(base: dict, **changes) -> dict:
    """Copy of ``base`` with changes; a value of ``...`` removes the key."""
    result = copy.deepcopy(base)
    for key, value in changes.items():
        key = key.replace("__", ".")
        if value is ...:
            result.pop(key, None)
        else:
            result[key] = value
    return result


def record(source: EventSource, log_type: str, data: dict, *, path="/synthetic", offset=0) -> SourceRecord:
    return SourceRecord(source=source, log_type=log_type, data=data, path=path, inode=1, offset=offset)


@pytest.fixture(scope="module")
def fixture_events(tmp_path_factory):
    """All synthetic fixture files, collected and normalised."""
    directory = tmp_path_factory.mktemp("logs")
    shutil.copytree(FIXTURES / "zeek", directory / "zeek")
    shutil.copy(FIXTURES / "suricata" / "eve.json", directory / "eve.json")
    records = SuricataCollector(directory / "eve.json", start_position="beginning").poll()
    records += ZeekCollector(directory / "zeek", start_position="beginning").poll()
    result = EventNormalizer(NODE).normalize_batch(records)
    assert result.rejected == []
    return records, result.events


def event_of(fixture_events, event_type, index=0):
    return [e for e in fixture_events[1] if e.event_type == event_type][index]


# --- Suricata -----------------------------------------------------------------------


def test_every_suricata_fixture_type_is_normalised(fixture_events):
    types = [e.event_type for e in fixture_events[1] if e.source is EventSource.SURICATA]

    assert types == ["suricata.alert", "suricata.dns", "suricata.flow", "suricata.http", "suricata.tls", "suricata.anomaly"]


def test_suricata_fields_follow_the_documented_mapping():
    event = normalize_suricata(ALERT, NODE)

    assert event.node_id == NODE
    assert event.source is EventSource.SURICATA
    assert event.event_type == "suricata.alert"
    assert event.timestamp == T0
    assert event.source_ip == IPv4Address("203.0.113.10") and event.source_port == 51515
    assert event.destination_ip == IPv4Address("10.8.0.1") and event.destination_port == 22
    assert event.protocol == "tcp"
    assert event.severity is Severity.HIGH


def test_suricata_dns_event_from_fixture(fixture_events):
    dns = event_of(fixture_events, "suricata.dns")

    assert (str(dns.source_ip), dns.source_port, str(dns.destination_ip), dns.destination_port) == (
        "10.8.0.1", 40000, "192.0.2.53", 53,
    )
    assert dns.protocol == "udp"
    assert dns.severity is None


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        (1, Severity.HIGH),
        (2, Severity.MEDIUM),
        (3, Severity.LOW),
        (4, Severity.INFO),
        (0, None),
        (5, None),
        ("1", None),
        (True, None),
        (..., None),
    ],
)
def test_alert_severity_mapping_is_explicit(severity, expected):
    alert = with_(ALERT, alert=with_(ALERT["alert"], severity=severity))

    assert normalize_suricata(alert, NODE).severity == expected


def test_alert_without_alert_object_has_no_severity():
    assert normalize_suricata(with_(ALERT, alert=...), NODE).severity is None


@pytest.mark.parametrize("event_type", ["dns", "flow", "http", "tls", "anomaly"])
def test_non_alert_events_never_get_a_severity(event_type):
    event = with_(ALERT, event_type=event_type)  # still carries alert.severity = 1

    assert normalize_suricata(event, NODE).severity is None


def test_missing_network_fields_stay_none():
    stats_like = {"timestamp": "2026-11-28T14:05:00+0000", "event_type": "stats", "stats": {"uptime": 1}}

    event = normalize_suricata(stats_like, NODE)

    assert (event.source_ip, event.source_port, event.destination_ip, event.destination_port, event.protocol) == (
        None, None, None, None, None,
    )


def test_icmp_event_without_ports_is_valid():
    event = normalize_suricata(with_(ALERT, src_port=..., dest_port=..., proto="ICMP"), NODE)

    assert event.source_port is None and event.protocol == "icmp"


def test_ipv6_addresses_are_supported():
    event = normalize_suricata(with_(ALERT, src_ip="2001:db8::10", dest_ip="fd00::1"), NODE)

    assert event.source_ip == IPv6Address("2001:db8::10")


def test_timestamp_offset_is_converted_to_utc():
    event = normalize_suricata(with_(ALERT, timestamp="2026-11-28T15:05:00.000000+0100"), NODE)

    assert event.timestamp == T0 and event.timestamp.tzinfo == UTC


@pytest.mark.parametrize(
    ("timestamp", "reason"),
    [
        (..., "missing timestamp"),
        (None, "missing timestamp"),
        ("yesterday", "not an ISO 8601 timestamp"),
        ("2026-13-45T00:00:00+0000", "not an ISO 8601 timestamp"),
        ("2026-11-28T14:05:00", "has no timezone"),
        (1795874700, "found a number"),  # EVE timestamps are always text
        (True, "found bool"),
    ],
)
def test_malformed_suricata_timestamps_are_rejected(timestamp, reason):
    with pytest.raises(NormalizationError, match=reason):
        normalize_suricata(with_(ALERT, timestamp=timestamp), NODE)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"src_ip": "999.0.0.1"}, "src_ip: '999.0.0.1' is not a valid IP address"),
        ({"dest_ip": "not-an-ip"}, "dest_ip"),
        ({"src_ip": ""}, "src_ip"),
        ({"src_ip": 12345}, "src_ip: expected an IP address string"),  # would otherwise become 0.0.48.57
        ({"src_port": -1}, "out of range"),
        ({"dest_port": 70000}, "out of range"),
        ({"src_port": "80"}, "expected an integer port"),
        ({"src_port": True}, "expected an integer port"),
        ({"dest_port": 22.0}, "expected an integer port"),
        ({"proto": 6}, "expected a protocol name"),
        ({"proto": "tcp; drop"}, "protocol"),
    ],
)
def test_invalid_addresses_ports_and_protocols_are_rejected(change, reason):
    with pytest.raises(NormalizationError, match=reason):
        normalize_suricata(with_(ALERT, **change), NODE)


def test_port_without_its_address_is_rejected_as_inconsistent():
    with pytest.raises(NormalizationError, match="src_port is set but src_ip is not"):
        normalize_suricata(with_(ALERT, src_ip=...), NODE)


@pytest.mark.parametrize("event_type", [..., None, "", "Alert", "../alert", 5])
def test_missing_or_invalid_event_type_is_rejected(event_type):
    with pytest.raises(NormalizationError, match="event_type"):
        normalize_suricata(with_(ALERT, event_type=event_type), NODE)


def test_record_whose_log_type_disagrees_with_its_event_type_is_rejected():
    mismatched = record(EventSource.SURICATA, "dns", ALERT)

    with pytest.raises(NormalizationError, match="does not match"):
        EventNormalizer(NODE).normalize(mismatched)


# --- Zeek ---------------------------------------------------------------------------


def test_zeek_conn_follows_the_documented_mapping(fixture_events):
    conn = event_of(fixture_events, "zeek.conn")

    assert conn.source is EventSource.ZEEK
    assert conn.timestamp == datetime(2026, 11, 28, 14, 5, 0, 123456, tzinfo=UTC)  # microseconds kept
    assert (str(conn.source_ip), conn.source_port) == ("203.0.113.10", 51515)
    assert (str(conn.destination_ip), conn.destination_port) == ("10.8.0.1", 22)
    assert conn.protocol == "tcp"
    assert conn.severity is None


def test_zeek_conn_with_unknown_transport(fixture_events):
    assert event_of(fixture_events, "zeek.conn", 2).protocol == "unknown_transport"


def test_zeek_dns_from_fixture(fixture_events):
    dns = event_of(fixture_events, "zeek.dns", 1)

    assert (str(dns.source_ip), dns.source_port, str(dns.destination_ip), dns.destination_port) == (
        "10.8.0.1", 40001, "192.0.2.53", 53,
    )
    assert dns.protocol == "udp"
    assert dns.raw_event["query"] == "a9f3k2l1m0q8w7e6r5t4.tunnel.example.invalid"


def test_zeek_notice_without_connection_uses_src_and_dst_without_ports(fixture_events):
    notice = event_of(fixture_events, "zeek.notice")

    assert (str(notice.source_ip), str(notice.destination_ip)) == ("203.0.113.10", "10.8.0.1")
    assert notice.source_port is None and notice.destination_port is None  # "p" is not mapped
    assert notice.protocol is None and notice.severity is None


def test_zeek_notice_with_connection_uses_its_tuple():
    row = with_(CONN, note="SSH::Password_Guessing", src="203.0.113.10", dst="10.8.0.1")

    event = normalize_zeek("notice", row, NODE)

    assert (event.source_port, event.destination_port) == (51515, 22)


def test_zeek_notice_whose_src_disagrees_with_its_connection_is_rejected():
    row = with_(CONN, note="Scan::Port_Scan", src="198.51.100.99")

    with pytest.raises(NormalizationError, match="disagrees with its connection tuple"):
        normalize_zeek("notice", row, NODE)


def test_zeek_weird_has_no_protocol_field(fixture_events):
    weird = event_of(fixture_events, "zeek.weird")

    assert weird.protocol is None
    assert (str(weird.source_ip), weird.destination_port) == ("203.0.113.10", 80)


def test_zeek_weird_without_connection_has_no_endpoints():
    row = {"ts": 1795874700.0, "uid": None, "id.orig_h": None, "id.orig_p": None, "id.resp_h": None,
           "id.resp_p": None, "name": "truncated_header", "addl": None, "notice": False, "peer": "zeek", "source": "IP"}

    event = normalize_zeek("weird", row, NODE)

    assert event.source_ip is None and event.destination_ip is None


def test_unsupported_zeek_log_is_rejected():
    with pytest.raises(NormalizationError, match="no mapping defined for Zeek log 'http'"):
        normalize_zeek("http", CONN, NODE)


def test_zeek_iso_timestamps_from_json_logs_are_accepted():
    assert normalize_zeek("conn", with_(CONN, ts="2026-11-28T14:05:00Z"), NODE).timestamp == T0


@pytest.mark.parametrize(
    ("ts", "reason"),
    [
        (None, "missing timestamp"),  # Zeek unset "-"
        (..., "missing timestamp"),
        ("yesterday", "not an ISO 8601 timestamp"),
        (float("nan"), "not a valid timestamp"),
        (float("inf"), "not a valid timestamp"),
        (1e20, "out of range"),
        (True, "found bool"),
        ([1795874700.0], "found list"),
    ],
)
def test_malformed_zeek_timestamps_are_rejected(ts, reason):
    with pytest.raises(NormalizationError, match=reason):
        normalize_zeek("conn", with_(CONN, ts=ts), NODE)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"id__orig_h": "300.1.1.1"}, "id.orig_h"),
        ({"id__resp_h": 167772161}, "id.resp_h: expected an IP address string"),
        ({"id__orig_p": 65536}, "out of range"),
        ({"id__resp_p": "22"}, "expected an integer port"),
    ],
)
def test_invalid_zeek_addresses_and_ports_are_rejected(change, reason):
    with pytest.raises(NormalizationError, match=reason):
        normalize_zeek("conn", with_(CONN, **change), NODE)


def test_zeek_port_without_address_is_rejected():
    with pytest.raises(NormalizationError, match="id.orig_p is set but id.orig_h is not"):
        normalize_zeek("conn", with_(CONN, id__orig_h=None), NODE)


# --- Raw events and identifiers -----------------------------------------------------


@pytest.mark.parametrize(("normalize", "data"), [(lambda d: normalize_suricata(d, NODE), ALERT),
                                                  (lambda d: normalize_zeek("conn", d, NODE), CONN)])
def test_raw_event_is_preserved_and_the_input_is_not_modified(normalize, data):
    original = copy.deepcopy(data)

    event = normalize(data)

    assert event.raw_event == original
    assert data == original
    assert event.raw_event is not data  # later changes to the input cannot alter the event


def test_fixture_raw_events_match_collected_records(fixture_events):
    records, events = fixture_events

    assert [e.raw_event for e in events] == [r.data for r in records]


def test_event_ids_are_deterministic_for_duplicate_detection():
    normalizer = EventNormalizer(NODE)
    first = normalizer.normalize(record(EventSource.SURICATA, "alert", ALERT))
    reread = normalizer.normalize(record(EventSource.SURICATA, "alert", copy.deepcopy(ALERT),
                                         path="/var/log/suricata/eve.json.1", offset=4096))
    reordered = normalize_suricata(dict(reversed(list(ALERT.items()))), NODE)

    assert first.event_id == reread.event_id == reordered.event_id


def test_event_ids_are_pinned_across_versions():
    # Changing how identifiers are computed would make re-read events look new
    # after an upgrade. Update these values only together with a data migration.
    golden_alert = {"timestamp": "2026-11-28T14:05:00.000000+0000", "event_type": "alert",
                    "src_ip": "203.0.113.10", "dest_ip": "10.8.0.1", "alert": {"severity": 1}}
    golden_conn = {"ts": 1795874700.0, "uid": "CGolden", "id.orig_h": "203.0.113.10", "id.orig_p": 51515,
                   "id.resp_h": "10.8.0.1", "id.resp_p": 22, "proto": "tcp"}

    assert normalize_suricata(golden_alert, "FOG-01").event_id == (
        "1df76886b196daacb7833de5e4579285d30a7af345cc335027e67ee4376244d9"
    )
    assert normalize_zeek("conn", golden_conn, "FOG-01").event_id == (
        "47f81b8d20b4a3fd26aff918979424e6c862a7e004116bfb457fa30c9709b798"
    )


def test_event_ids_differ_by_content_node_and_source():
    base = normalize_suricata(ALERT, NODE).event_id

    assert normalize_suricata(with_(ALERT, flow_id=2), NODE).event_id != base
    assert normalize_suricata(ALERT, "FOG-02").event_id != base
    # A Zeek row with the same content as an EVE object is still a different event.
    assert normalize_zeek("conn", with_(CONN), NODE).event_id != normalize_suricata(with_(ALERT), NODE).event_id


def test_all_fixture_events_have_distinct_ids(fixture_events):
    ids = [e.event_id for e in fixture_events[1]]

    assert len(ids) == len(set(ids)) == 13


# --- Batch normalisation ------------------------------------------------------------


def test_batch_keeps_valid_events_and_reports_rejected_ones(caplog):
    normalizer = EventNormalizer(NODE)
    records = [
        record(EventSource.SURICATA, "alert", ALERT),
        record(EventSource.SURICATA, "alert", with_(ALERT, src_ip="bad"), offset=100),
        record(EventSource.ZEEK, "conn", CONN),
        record(EventSource.ZEEK, "http", CONN, offset=200),
    ]

    result = normalizer.normalize_batch(records)

    assert [e.event_type for e in result.events] == ["suricata.alert", "zeek.conn"]
    assert [(r.record.offset, r.reason.split(":")[0]) for r in result.rejected] == [(100, "src_ip"), (200, "no mapping defined for Zeek log 'http'")]
    assert normalizer.stats.normalized == 2 and normalizer.stats.rejected == 2
    logged = [r for r in caplog.records if r.__dict__.get("event") == "normalizer.rejected"]
    assert [r.offset for r in logged] == [100, 200]


def test_unexpected_errors_reject_the_record_without_stopping_the_batch(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("bug")

    monkeypatch.setattr(module, "normalize_zeek", broken)
    normalizer = EventNormalizer(NODE)

    result = normalizer.normalize_batch(
        [record(EventSource.ZEEK, "conn", CONN), record(EventSource.SURICATA, "alert", ALERT)]
    )

    assert [e.event_type for e in result.events] == ["suricata.alert"]
    assert result.rejected[0].reason == "unexpected normalisation error"


@pytest.mark.parametrize("node_id", ["", "FOG 01", "../x"])
def test_normalizer_requires_a_valid_node_id(node_id):
    with pytest.raises(ValueError, match="invalid node id"):
        EventNormalizer(node_id)


def test_normalizer_from_settings(settings_from_env):
    assert EventNormalizer.from_settings(settings_from_env(NODE_ID="FOG-09")).node_id == "FOG-09"


# --- Mapping tables -----------------------------------------------------------------


def _zeek_fixture_fields(log_type: str) -> set[str]:
    text = (FIXTURES / "zeek" / f"{log_type}.log").read_text()
    return set(text.split("#fields\t")[1].split("\n")[0].split("\t"))


def _mapped_fields(mapping) -> set[str]:
    return {name for name in dataclasses.astuple(mapping) if name}


@pytest.mark.parametrize("log_type", sorted(ZEEK_MAPPINGS))
def test_every_mapped_zeek_field_exists_in_that_log(log_type):
    mapped = _mapped_fields(ZEEK_MAPPINGS[log_type])
    if log_type == "notice":
        mapped |= set(module.ZEEK_NOTICE_ADDRESSES.values())

    assert mapped <= _zeek_fixture_fields(log_type)


def test_zeek_mappings_pair_each_port_with_its_own_endpoint():
    for mapping in ZEEK_MAPPINGS.values():
        assert (mapping.source_ip, mapping.source_port) == ("id.orig_h", "id.orig_p")
        assert (mapping.destination_ip, mapping.destination_port) == ("id.resp_h", "id.resp_p")


def test_every_mapped_suricata_field_exists_in_the_fixture_alert():
    alert = SuricataCollector(FIXTURES / "suricata" / "eve.json", start_position="beginning").poll()[0].data

    assert _mapped_fields(SURICATA_MAPPING) <= set(alert)


def test_parse_timestamp_is_usable_on_its_own():
    assert parse_timestamp("2026-11-28T14:05:00Z", "ts", allow_epoch=False) == T0
