"""SuricataCollector tests, on synthetic EVE data only."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from fog_agent.collectors import (
    DEFAULT_SURICATA_EVENT_TYPES,
    JsonFileCheckpointStore,
    MemoryCheckpointStore,
    SuricataCollector,
)
from fog_agent.collectors.base import MAX_LOGGED_MALFORMED
from fog_agent.models.events import EventSource

FIXTURE = Path(__file__).parent / "fixtures" / "suricata" / "eve.json"
FIXTURE_EVENTS = [json.loads(line) for line in FIXTURE.read_text().splitlines()]

ALERT_LINE = json.dumps({"timestamp": "2026-11-28T14:05:00.000000+0000", "event_type": "alert", "alert": {"severity": 1}})
DNS_LINE = json.dumps({"timestamp": "2026-11-28T14:05:01.000000+0000", "event_type": "dns", "dns": {"rrname": "a.example.test"}})


@pytest.fixture
def eve(tmp_path: Path) -> Path:
    return tmp_path / "eve.json"


def collector_for(path: Path, **options) -> SuricataCollector:
    options.setdefault("start_position", "beginning")
    return SuricataCollector(path, **options)


def write(path: Path, *lines: str, newline: bool = True) -> None:
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + ("\n" if newline else ""))


def malformed_events(caplog):
    return [r for r in caplog.records if r.__dict__.get("event") == "collector.malformed_line"]


# --- Valid events -----------------------------------------------------------------


def test_fixture_events_are_collected_by_event_type(eve):
    shutil.copy(FIXTURE, eve)
    collector = collector_for(eve)

    records = collector.poll()

    assert [r.log_type for r in records] == ["alert", "dns", "flow", "http", "tls", "anomaly"]
    assert all(r.source is EventSource.SURICATA for r in records)
    assert collector.stats.filtered_records == 1  # the "stats" event
    assert collector.stats.malformed_lines == 0


def test_record_data_is_the_original_eve_object(eve):
    shutil.copy(FIXTURE, eve)

    records = collector_for(eve).poll()

    assert [r.data for r in records] == FIXTURE_EVENTS[:6]
    assert records[0].data["timestamp"] == "2026-11-28T14:05:00.000100+0000"  # preserved verbatim


def test_only_selected_event_types_are_emitted(eve):
    shutil.copy(FIXTURE, eve)
    collector = collector_for(eve, event_types=["alert", "tls"])

    assert [r.log_type for r in collector.poll()] == ["alert", "tls"]
    assert collector.stats.filtered_records == 5


def test_default_event_types_match_the_specification():
    assert set(DEFAULT_SURICATA_EVENT_TYPES) == {"alert", "dns", "flow", "http", "tls", "anomaly"}


def test_empty_event_type_selection_is_rejected(eve):
    with pytest.raises(ValueError, match="at least one"):
        SuricataCollector(eve, event_types=[])


# --- Invalid and incomplete input -------------------------------------------------


def test_invalid_json_is_skipped_logged_and_does_not_stop_collection(eve, caplog):
    write(eve, ALERT_LINE, '{"event_type": "alert", broken', DNS_LINE)
    collector = collector_for(eve)

    assert [r.log_type for r in collector.poll()] == ["alert", "dns"]
    assert collector.stats.malformed_lines == 1
    [logged] = malformed_events(caplog)
    assert "invalid JSON" in logged.reason
    assert logged.offset == len(ALERT_LINE) + 1


@pytest.mark.parametrize(
    ("bad_line", "reason"),
    [
        ("[1, 2, 3]", "expected a JSON object"),
        ('"just a string"', "expected a JSON object"),
        ('{"timestamp": "2026-11-28T14:05:00+0000"}', "event_type"),
        ('{"event_type": 5}', "event_type"),
        ('{"event_type": ""}', "event_type"),
        ("[" * 100_000, "nested too deeply"),
    ],
)
def test_structurally_invalid_events_are_rejected(eve, caplog, bad_line, reason):
    write(eve, bad_line, ALERT_LINE)
    collector = collector_for(eve)

    assert [r.log_type for r in collector.poll()] == ["alert"]
    assert reason in malformed_events(caplog)[0].reason


def test_invalid_utf8_is_rejected_not_crashing(eve, caplog):
    eve.write_bytes(b'{"event_type": "alert", "x": "\xff\xfe"}\n' + ALERT_LINE.encode() + b"\n")
    collector = collector_for(eve)

    assert len(collector.poll()) == 1
    assert collector.stats.malformed_lines == 1


def test_half_written_event_is_parsed_once_complete(eve):
    write(eve, ALERT_LINE[:25], newline=False)
    collector = collector_for(eve)

    assert collector.poll() == []
    assert collector.stats.malformed_lines == 0  # never parsed early
    write(eve, ALERT_LINE[25:])
    assert [r.log_type for r in collector.poll()] == ["alert"]


def test_event_cut_off_by_rotation_is_counted_as_malformed(eve):
    write(eve, ALERT_LINE)
    collector = collector_for(eve)
    collector.poll()

    write(eve, DNS_LINE[:20], newline=False)  # sensor rotated mid-write
    eve.rename(eve.with_name("eve.json.1"))
    write(eve, DNS_LINE)

    records = collector.poll() + collector.poll()

    assert [r.log_type for r in records] == ["dns"]
    assert collector.stats.malformed_lines == 1


def test_malformed_line_logging_is_capped(eve, caplog):
    write(eve, *(["not json"] * (MAX_LOGGED_MALFORMED + 15)))
    collector = collector_for(eve)

    collector.poll()

    assert collector.stats.malformed_lines == MAX_LOGGED_MALFORMED + 15
    warnings = [r for r in caplog.records if r.levelname == "WARNING"]
    assert len(warnings) == MAX_LOGGED_MALFORMED + 1  # + one "suppressing" notice


# --- Rotation, truncation, duplicates ---------------------------------------------


def test_rotation_loses_and_duplicates_nothing(eve):
    lines = FIXTURE.read_text().splitlines()
    write(eve, *lines[:3])
    collector = collector_for(eve)
    first = collector.poll()

    write(eve, lines[3])
    eve.rename(eve.with_name("eve.json.1"))
    write(eve, *lines[4:])
    second = collector.poll() + collector.poll()

    assert [r.data for r in first + second] == FIXTURE_EVENTS[:6]


def test_copytruncate_reads_new_events_only(eve):
    write(eve, ALERT_LINE, ALERT_LINE)
    collector = collector_for(eve)
    assert len(collector.poll()) == 2

    eve.write_text(DNS_LINE + "\n")

    assert [r.log_type for r in collector.poll()] == ["dns"]
    assert collector.stats.truncations == 1


def test_restart_does_not_emit_committed_events_again(eve, tmp_path):
    state = tmp_path / "offsets.json"
    shutil.copy(FIXTURE, eve)
    with collector_for(eve, checkpoint_store=JsonFileCheckpointStore(state)) as first:
        assert len(first.poll()) == 6
        first.commit()

    write(eve, DNS_LINE)
    second = collector_for(eve, checkpoint_store=JsonFileCheckpointStore(state))

    assert [r.data for r in second.poll()] == [json.loads(DNS_LINE)]


def test_source_file_is_unchanged_after_collection(eve):
    shutil.copy(FIXTURE, eve)
    before = eve.read_bytes()

    with collector_for(eve) as collector:
        collector.poll()
        collector.commit()

    assert eve.read_bytes() == before == FIXTURE.read_bytes()


# --- Configuration ----------------------------------------------------------------


def test_built_from_node_settings(settings_from_env, tmp_path):
    settings = settings_from_env(
        SURICATA_EVE_PATH=str(tmp_path / "eve.json"),
        SURICATA_EVENT_TYPES="alert,dns",
        COLLECTOR_START_POSITION="beginning",
        COLLECTOR_POLL_INTERVAL="0.5",
    )

    collector = SuricataCollector.from_settings(settings, MemoryCheckpointStore())

    assert collector.paths == [tmp_path / "eve.json"]
    assert collector.event_types == {"alert", "dns"}
    assert collector.poll_interval == 0.5
