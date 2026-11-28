"""ZeekCollector tests, on synthetic Zeek TSV logs only."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fog_agent.collectors import JsonFileCheckpointStore, MemoryCheckpointStore, ZeekCollector
from fog_agent.collectors.zeek_collector import ZeekHeader, convert_value
from fog_agent.models.events import EventSource

FIXTURES = Path(__file__).parent / "fixtures" / "zeek"

CONN_FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service"]
CONN_TYPES = ["time", "string", "addr", "port", "addr", "port", "enum", "string"]
CONN_ROW = ["1795874700.000000", "CSynthA", "203.0.113.10", "51515", "10.8.0.1", "22", "tcp", "ssh"]
CONN_EXPECTED = {
    "ts": 1795874700.0,
    "uid": "CSynthA",
    "id.orig_h": "203.0.113.10",
    "id.orig_p": 51515,
    "id.resp_h": "10.8.0.1",
    "id.resp_p": 22,
    "proto": "tcp",
    "service": "ssh",
}


def zeek_text(
    fields=CONN_FIELDS,
    types=CONN_TYPES,
    rows=(CONN_ROW,),
    *,
    separator="\t",
    set_separator=",",
    empty="(empty)",
    unset="-",
    path="conn",
) -> str:
    escaped = "".join(f"\\x{ord(char):02x}" for char in separator)
    lines = [
        f"#separator {escaped}",
        f"#set_separator{separator}{set_separator}",
        f"#empty_field{separator}{empty}",
        f"#unset_field{separator}{unset}",
        f"#path{separator}{path}",
        f"#open{separator}2026-11-28-14-00-00",
        "#fields" + separator + separator.join(fields),
        "#types" + separator + separator.join(types),
    ]
    lines += [separator.join(row) for row in rows]
    return "\n".join(lines) + "\n"


def append(path: Path, text: str) -> None:
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(text)


def collector_for(log_dir: Path, logs=("conn",), **options) -> ZeekCollector:
    options.setdefault("start_position", "beginning")
    return ZeekCollector(log_dir, logs=logs, **options)


def by_type(records, log_type):
    return [r.data for r in records if r.log_type == log_type]


@pytest.fixture
def zeek_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "current"
    directory.mkdir()
    return directory


@pytest.fixture
def fixture_records(zeek_dir):
    for name in ("conn", "dns", "notice", "weird"):
        shutil.copy(FIXTURES / f"{name}.log", zeek_dir)
    collector = collector_for(zeek_dir, logs=("conn", "dns", "notice", "weird"))
    return collector, collector.poll()


# --- Parsing the synthetic fixtures -----------------------------------------------


def test_all_four_logs_are_collected(fixture_records):
    collector, records = fixture_records

    assert [r.log_type for r in records] == ["conn"] * 3 + ["dns"] * 2 + ["notice", "weird"]
    assert all(r.source is EventSource.ZEEK for r in records)
    assert collector.stats.malformed_lines == 0  # #open/#close and all metadata understood


def test_conn_values_are_converted_by_declared_type(fixture_records):
    first = by_type(fixture_records[1], "conn")[0]

    assert first["id.orig_p"] == 51515 and first["id.resp_p"] == 22
    assert first["duration"] == 1.502
    assert first["orig_bytes"] == 2120
    assert first["local_orig"] is False and first["local_resp"] is True
    assert first["service"] == "ssh"
    assert first["history"] == "ShAdDaFf"
    assert first["id.orig_h"] == "203.0.113.10"


def test_timestamp_is_preserved_exactly(fixture_records):
    ts = by_type(fixture_records[1], "conn")[0]["ts"]

    assert repr(ts) == "1795874700.123456"
    assert datetime.fromtimestamp(ts, UTC) == datetime(2026, 11, 28, 14, 5, 0, 123456, tzinfo=UTC)


def test_unset_and_empty_markers(fixture_records):
    conn = by_type(fixture_records[1], "conn")

    assert conn[1]["service"] is None and conn[1]["duration"] is None and conn[1]["orig_bytes"] is None
    assert conn[0]["tunnel_parents"] == []  # (empty) set
    assert by_type(fixture_records[1], "notice")[0]["uid"] is None


def test_sets_and_vectors_become_typed_lists(fixture_records):
    conn = by_type(fixture_records[1], "conn")
    dns = by_type(fixture_records[1], "dns")

    assert conn[2]["tunnel_parents"] == ["CSynthTun01", "CSynthTun02"]
    assert conn[2]["proto"] == "unknown_transport"
    assert dns[0]["answers"] == ["192.0.2.10", "192.0.2.11"]
    assert dns[0]["TTLs"] == [300.0, 300.0]
    assert dns[1]["answers"] is None and dns[1]["rcode"] == 3
    assert by_type(fixture_records[1], "notice")[0]["actions"] == ["Notice::ACTION_LOG"]


def test_every_row_has_exactly_its_header_columns(fixture_records):
    header_fields = {
        name: (FIXTURES / f"{name}.log").read_text().split("#fields\t")[1].split("\n")[0].split("\t")
        for name in ("conn", "dns", "notice", "weird")
    }

    for record in fixture_records[1]:
        assert list(record.data) == header_fields[record.log_type]


# --- Metadata handling ------------------------------------------------------------


def test_columns_are_mapped_by_name_not_position(zeek_dir):
    order = list(reversed(range(len(CONN_FIELDS))))
    append(
        zeek_dir / "conn.log",
        zeek_text([CONN_FIELDS[i] for i in order], [CONN_TYPES[i] for i in order], [[CONN_ROW[i] for i in order]]),
    )

    [record] = collector_for(zeek_dir).poll()

    assert record.data == CONN_EXPECTED


def test_custom_separator_and_markers_from_metadata(zeek_dir):
    fields = ["ts", "query", "answers", "rtt", "note"]
    types = ["time", "string", "vector[string]", "interval", "string"]
    rows = [["1795874700.0", "a.example.test", "192.0.2.1;192.0.2.2", "NULL", "EMPTY"]]
    append(
        zeek_dir / "dns.log",
        zeek_text(fields, types, rows, separator="|", set_separator=";", empty="EMPTY", unset="NULL", path="dns"),
    )

    [record] = collector_for(zeek_dir, logs=("dns",)).poll()

    assert record.data == {
        "ts": 1795874700.0,
        "query": "a.example.test",
        "answers": ["192.0.2.1", "192.0.2.2"],
        "rtt": None,
        "note": "",
    }


def test_log_type_falls_back_to_file_name_without_path_header(zeek_dir):
    text = zeek_text().replace("#path\tconn\n", "")
    append(zeek_dir / "weird.log", text)

    [record] = collector_for(zeek_dir, logs=("weird",)).poll()

    assert record.log_type == "weird"


def test_header_without_a_column_yields_records_without_that_key(zeek_dir):
    append(zeek_dir / "conn.log", zeek_text(CONN_FIELDS[:-1], CONN_TYPES[:-1], [CONN_ROW[:-1]]))

    [record] = collector_for(zeek_dir).poll()

    assert "service" not in record.data
    assert record.data["id.resp_p"] == 22


def test_new_schema_inside_a_file_applies_to_following_rows(zeek_dir):
    text = zeek_text() + "#fields\tts\tname\n#types\ttime\tstring\n1795874701.0\tsecond_schema\n"
    append(zeek_dir / "conn.log", text)

    first, second = collector_for(zeek_dir).poll()

    assert first.data == CONN_EXPECTED
    assert second.data == {"ts": 1795874701.0, "name": "second_schema"}


def test_escaped_bytes_in_values_are_kept_escaped(zeek_dir):
    append(zeek_dir / "conn.log", zeek_text(rows=[CONN_ROW[:-1] + ["evil\\x0a\\x1b[31m"]]))

    [record] = collector_for(zeek_dir).poll()

    assert record.data["service"] == "evil\\x0a\\x1b[31m"  # literal backslashes, no control chars


# --- Malformed input --------------------------------------------------------------


@pytest.mark.parametrize(
    ("bad_row", "reason"),
    [
        (CONN_ROW[:-2], "expected 8 fields, found 6"),
        (CONN_ROW + ["extra"], "expected 8 fields, found 9"),
        (CONN_ROW[:3] + ["not-a-port"] + CONN_ROW[4:], "'id.orig_p'"),
        (["yesterday"] + CONN_ROW[1:], "'ts'"),
    ],
)
def test_bad_rows_are_skipped_and_good_rows_kept(zeek_dir, caplog, bad_row, reason):
    append(zeek_dir / "conn.log", zeek_text(rows=[bad_row, CONN_ROW]))
    collector = collector_for(zeek_dir)

    assert [r.data for r in collector.poll()] == [CONN_EXPECTED]
    assert collector.stats.malformed_lines == 1
    [logged] = [r for r in caplog.records if r.__dict__.get("event") == "collector.malformed_line"]
    assert reason in logged.reason


def test_bool_must_be_t_or_f(zeek_dir):
    append(zeek_dir / "conn.log", zeek_text(["ts", "local_orig"], ["time", "bool"], [["1795874700.0", "Y"]]))

    collector = collector_for(zeek_dir)

    assert collector.poll() == []
    assert collector.stats.malformed_lines == 1


def test_row_before_any_header_is_malformed(zeek_dir):
    append(zeek_dir / "conn.log", "\t".join(CONN_ROW) + "\n")
    collector = collector_for(zeek_dir)

    assert collector.poll() == []
    assert collector.stats.malformed_lines == 1


def test_types_and_fields_length_mismatch_is_malformed(zeek_dir):
    append(zeek_dir / "conn.log", zeek_text(types=CONN_TYPES[:-1]))
    collector = collector_for(zeek_dir)

    assert collector.poll() == []
    assert collector.stats.malformed_lines == 1


def test_invalid_utf8_is_escaped_not_crashing(zeek_dir):
    (zeek_dir / "conn.log").write_bytes(zeek_text(rows=[]).encode() + "\t".join(CONN_ROW[:-1]).encode() + b"\tb\xffd\n")

    [record] = collector_for(zeek_dir).poll()

    assert record.data["service"] == "b\\xffd"


def test_json_formatted_zeek_logs_are_accepted(zeek_dir):
    row = {"ts": 1795874700.5, "uid": "CJson1", "query": "j.example.test", "id.orig_h": "10.8.0.1"}
    append(zeek_dir / "dns.log", json.dumps(row) + "\n")

    [record] = collector_for(zeek_dir, logs=("dns",)).poll()

    assert record.log_type == "dns" and record.data == row


def test_container_with_unset_element():
    assert convert_value("1.0,-,3.0", "vector[interval]", ZeekHeader()) == [1.0, None, 3.0]


# --- Incremental reading, rotation, truncation ------------------------------------


def test_rows_are_read_incrementally_including_partial_rows(zeek_dir):
    log = zeek_dir / "conn.log"
    append(log, zeek_text(rows=[]))
    collector = collector_for(zeek_dir)
    assert collector.poll() == []

    row = "\t".join(CONN_ROW)
    append(log, row[:20])
    assert collector.poll() == []
    append(log, row[20:] + "\n")
    assert [r.data for r in collector.poll()] == [CONN_EXPECTED]


def test_restart_mid_file_recovers_the_header_and_skips_committed_rows(zeek_dir, tmp_path):
    state = tmp_path / "offsets.json"
    log = zeek_dir / "conn.log"
    append(log, zeek_text())
    with collector_for(zeek_dir, checkpoint_store=JsonFileCheckpointStore(state)) as first:
        assert len(first.poll()) == 1
        first.commit()

    append(log, "\t".join(CONN_ROW[:1] + ["CSynthB"] + CONN_ROW[2:]) + "\n")
    second = collector_for(zeek_dir, checkpoint_store=JsonFileCheckpointStore(state))

    [record] = second.poll()
    assert record.data == {**CONN_EXPECTED, "uid": "CSynthB"}  # typed values: header was recovered


def test_start_at_end_recovers_the_header_for_new_rows(zeek_dir):
    shutil.copy(FIXTURES / "conn.log", zeek_dir)
    collector = collector_for(zeek_dir, start_position="end")
    assert collector.poll() == []

    fixture_row = next(line for line in (FIXTURES / "conn.log").read_text().splitlines() if not line.startswith("#"))
    append(zeek_dir / "conn.log", fixture_row.replace("CSynth0001", "CSynthNew") + "\n")

    [record] = collector.poll()
    assert record.data["uid"] == "CSynthNew"
    assert record.data["id.orig_p"] == 51515 and record.data["tunnel_parents"] == []  # typed via recovered header


def test_rotation_reads_old_tail_with_old_header_and_new_file_with_its_own(zeek_dir):
    log = zeek_dir / "conn.log"
    append(log, zeek_text())
    collector = collector_for(zeek_dir)
    collector.poll()

    append(log, "\t".join(CONN_ROW[:1] + ["COldTail"] + CONN_ROW[2:]) + "\n")
    log.rename(zeek_dir / "conn.14:00:00-15:00:00.log")
    order = [7, 6, 5, 4, 3, 2, 1, 0]
    new_row = CONN_ROW[:1] + ["CNewFile"] + CONN_ROW[2:]
    append(log, zeek_text([CONN_FIELDS[i] for i in order], [CONN_TYPES[i] for i in order], [[new_row[i] for i in order]]))

    records = collector.poll()
    collector.poll()  # finishes and closes the rotated file

    assert [r.data["uid"] for r in records] == ["COldTail", "CNewFile"]
    assert all(r.data["id.orig_p"] == 51515 for r in records)
    assert len(collector._headers) == 1  # header state of the closed file was dropped


def test_truncation_resets_header_state(zeek_dir):
    log = zeek_dir / "conn.log"
    append(log, zeek_text())
    collector = collector_for(zeek_dir)
    collector.poll()

    log.write_text(zeek_text(separator="|"))  # rewritten in place with another separator

    assert [r.data for r in collector.poll()] == [CONN_EXPECTED]
    assert collector.stats.truncations == 1


def test_missing_logs_are_waited_for(zeek_dir):
    append(zeek_dir / "conn.log", zeek_text())
    collector = collector_for(zeek_dir, logs=("conn", "notice"), start_position="end")
    assert collector.poll() == []

    shutil.copy(FIXTURES / "notice.log", zeek_dir)  # first notice appears later

    assert [r.log_type for r in collector.poll()] == ["notice"]


# --- Configuration ----------------------------------------------------------------


@pytest.mark.parametrize("names", [["../../etc/passwd"], ["conn.log"], ["Conn"], [""], []])
def test_invalid_log_names_are_rejected(zeek_dir, names):
    with pytest.raises(ValueError):
        ZeekCollector(zeek_dir, logs=names)


def test_built_from_node_settings(settings_from_env, tmp_path):
    settings = settings_from_env(ZEEK_LOG_PATH=str(tmp_path), ZEEK_LOGS="conn,weird")

    collector = ZeekCollector.from_settings(settings, MemoryCheckpointStore())

    assert collector.paths == [tmp_path / "conn.log", tmp_path / "weird.log"]
