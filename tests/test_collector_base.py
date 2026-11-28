"""Tests for the shared tailing machinery: incremental reads, partial lines,
rotation, truncation, persistent offsets and the async batch interface."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
from pathlib import Path

import pytest

from fog_agent.collectors.base import (
    BaseCollector,
    Checkpoint,
    JsonFileCheckpointStore,
    MemoryCheckpointStore,
    checkpoint_key,
)
from fog_agent.models.events import EventSource


class LineCollector(BaseCollector):
    """Returns each line's text, to test the shared machinery without a real parser."""

    source = EventSource.SURICATA

    def __init__(self, *paths, **options):
        options.setdefault("start_position", "beginning")
        super().__init__(paths, **options)

    def parse_line(self, line, tailer):
        return self._record(line, "line", {"text": line.data.decode()})


def texts(records):
    return [record.data["text"] for record in records]


def append(path: Path, text: str) -> None:
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(text)


def file_state(path: Path) -> tuple[str, int, int]:
    st = path.stat()
    return hashlib.sha256(path.read_bytes()).hexdigest(), st.st_size, st.st_mtime_ns


@pytest.fixture
def log(tmp_path: Path) -> Path:
    return tmp_path / "sensor.log"


# --- Incremental reading ----------------------------------------------------------


def test_reads_only_new_complete_lines(log):
    append(log, "a\nb\n")
    collector = LineCollector(log)

    assert texts(collector.poll()) == ["a", "b"]
    assert collector.poll() == []
    append(log, "c\n")
    assert texts(collector.poll()) == ["c"]


def test_incomplete_line_is_held_until_it_is_finished(log):
    append(log, "a\npart")
    collector = LineCollector(log)

    assert texts(collector.poll()) == ["a"]
    append(log, "ial")
    assert collector.poll() == []
    append(log, "\n")
    assert texts(collector.poll()) == ["partial"]


def test_blank_lines_are_skipped_and_crlf_is_stripped(log):
    append(log, "a\r\n\n   \nb\n")

    assert texts(LineCollector(log).poll()) == ["a", "b"]


def test_record_carries_its_location(log):
    append(log, "first\nsecond\n")

    first, second = LineCollector(log).poll()

    assert (first.path, first.offset) == (str(log), 0)
    assert second.offset == len("first\n")
    assert first.inode == log.stat().st_ino


def test_batch_size_is_a_strict_limit(log):
    append(log, "".join(f"{i}\n" for i in range(10)))
    collector = LineCollector(log, max_batch_lines=3)

    batches = [texts(collector.poll()) for _ in range(5)]

    assert batches == [["0", "1", "2"], ["3", "4", "5"], ["6", "7", "8"], ["9"], []]


def test_oversized_lines_are_skipped_without_buffering_them(log):
    append(log, "short\n" + "x" * 200_000 + "\nafter\n")
    collector = LineCollector(log, max_line_bytes=1000)

    assert texts(collector.poll()) == ["short", "after"]
    assert collector.stats.oversized_lines == 1


def test_start_at_end_skips_backlog_and_the_line_being_written(log):
    append(log, "old-1\nold-2\nin-prog")
    collector = LineCollector(log, start_position="end")

    assert collector.poll() == []
    append(log, "ress\nnew\n")
    assert texts(collector.poll()) == ["new"]


def test_file_created_after_startup_is_read_from_its_beginning(log):
    collector = LineCollector(log, start_position="end")

    assert collector.poll() == []
    append(log, "a\nb\n")
    assert texts(collector.poll()) == ["a", "b"]


# --- Rotation and truncation ------------------------------------------------------


def test_rename_rotation_finishes_old_file_then_reads_new_one(log):
    append(log, "a\n")
    collector = LineCollector(log)
    assert texts(collector.poll()) == ["a"]

    append(log, "b\n")
    log.rename(log.with_name("sensor.log.1"))
    append(log.with_name("sensor.log.1"), "c\n")  # sensor still writing to the old file
    append(log, "d\n")

    assert texts(collector.poll()) == ["b", "c", "d"]
    assert collector.poll() == []
    append(log, "e\n")
    assert texts(collector.poll()) == ["e"]
    assert collector.stats.rotations == 1
    assert len(collector._tailers[checkpoint_key(log)].active_keys()) == 1  # old file closed


def test_unterminated_last_line_of_rotated_file_is_not_lost(log):
    append(log, "a\n")
    collector = LineCollector(log)
    collector.poll()

    append(log, "final-without-newline")
    log.rename(log.with_name("sensor.log.1"))
    append(log, "new\n")

    seen = texts(collector.poll()) + texts(collector.poll())

    assert sorted(seen) == ["final-without-newline", "new"]


def test_deleted_file_is_finished_and_its_replacement_read(log):
    append(log, "a\n")
    collector = LineCollector(log)
    collector.poll()

    append(log, "b\n")
    os.remove(log)
    assert texts(collector.poll()) == ["b"]
    assert collector.poll() == []

    append(log, "c\n")
    assert texts(collector.poll()) == ["c"]


def test_copytruncate_restarts_from_the_beginning(log):
    append(log, "a\nb\n")
    collector = LineCollector(log)
    collector.poll()

    log.write_text("c\n")  # same inode, truncated then rewritten

    assert texts(collector.poll()) == ["c"]
    assert collector.stats.truncations == 1


def test_truncation_followed_by_regrowth_past_old_offset_is_detected(log):
    append(log, "a\n")
    collector = LineCollector(log)
    collector.poll()

    log.write_text("zzzzzzzz\nyyyyyyyy\n")  # larger than before, so size alone cannot tell

    assert texts(collector.poll()) == ["zzzzzzzz", "yyyyyyyy"]
    assert collector.stats.truncations == 1


# --- Persistent offsets and duplicates --------------------------------------------


def test_restart_resumes_after_committed_lines_without_duplicates(log, tmp_path):
    state = tmp_path / "state" / "offsets.json"
    append(log, "a\nb\n")
    with LineCollector(log, checkpoint_store=JsonFileCheckpointStore(state)) as first:
        assert texts(first.poll()) == ["a", "b"]
        first.commit()

    second = LineCollector(log, checkpoint_store=JsonFileCheckpointStore(state))
    assert second.poll() == []
    append(log, "c\n")
    assert texts(second.poll()) == ["c"]


def test_uncommitted_lines_are_replayed_after_restart(log):
    store = MemoryCheckpointStore()
    append(log, "backlog\n")
    first = LineCollector(log, checkpoint_store=store, start_position="end")
    first.poll()
    append(log, "new\n")
    assert texts(first.poll()) == ["new"]
    first.close()  # crashed before commit()

    second = LineCollector(log, checkpoint_store=store, start_position="end")

    assert texts(second.poll()) == ["new"]  # at-least-once: replayed, not skipped


def test_offset_of_an_unfinished_line_survives_restart(log):
    store = MemoryCheckpointStore()
    append(log, "a\npart")
    with LineCollector(log, checkpoint_store=store) as first:
        first.poll()
        first.commit()

    append(log, "ial\n")

    assert texts(LineCollector(log, checkpoint_store=store).poll()) == ["partial"]


def test_restart_finishes_a_file_rotated_while_stopped(log):
    store = MemoryCheckpointStore()
    append(log, "a\n")
    with LineCollector(log, checkpoint_store=store) as first:
        first.poll()
        first.commit()

    append(log, "b\n")
    log.rename(log.with_name("sensor.log.1"))
    append(log, "c\n")

    assert texts(LineCollector(log, checkpoint_store=store).poll()) == ["b", "c"]


def test_checkpoint_of_a_replaced_file_is_not_applied(log):
    store = MemoryCheckpointStore()
    append(log, "original line\n")
    with LineCollector(log, checkpoint_store=store) as first:
        first.poll()
        first.commit()

    os.remove(log)
    append(log, "x\n")  # may even reuse the inode; the fingerprint differs

    assert texts(LineCollector(log, checkpoint_store=store).poll()) == ["x"]


def test_commit_saving_is_throttled_and_close_flushes(log):
    store = MemoryCheckpointStore()
    append(log, "a\n")
    collector = LineCollector(log, checkpoint_store=store, checkpoint_interval=3600)
    collector.poll()  # persists the start position (offset 0) immediately
    collector.commit()

    assert store.get(checkpoint_key(log)).offset == 0
    collector.close()
    assert store.get(checkpoint_key(log)).offset == 2


def test_checkpoint_save_failure_does_not_stop_collection(log, caplog):
    class BrokenStore(MemoryCheckpointStore):
        def put_many(self, checkpoints):
            raise OSError("disk full")

    append(log, "a\n")
    collector = LineCollector(log, checkpoint_store=BrokenStore(), checkpoint_interval=0)

    assert texts(collector.poll()) == ["a"]
    collector.commit()
    append(log, "b\n")
    assert texts(collector.poll()) == ["b"]
    assert collector.stats.checkpoint_failures >= 1
    assert any(r.__dict__.get("event") == "collector.checkpoint_failed" for r in caplog.records)


def test_same_path_cannot_be_collected_twice(log):
    with pytest.raises(ValueError, match="more than once"):
        LineCollector(log, Path(str(log)))


# --- Checkpoint store -------------------------------------------------------------


def _checkpoint(offset: int = 10) -> Checkpoint:
    return Checkpoint(device=1, inode=2, offset=offset, fingerprint="0" * 64, fingerprint_size=0)


def test_json_store_round_trip_and_atomic_write(tmp_path):
    path = tmp_path / "nested" / "offsets.json"
    JsonFileCheckpointStore(path).put_many({"/var/log/a": _checkpoint(10)})

    assert JsonFileCheckpointStore(path).get("/var/log/a") == _checkpoint(10)
    assert json.loads(path.read_text())["version"] == 1
    assert [p.name for p in path.parent.iterdir()] == ["offsets.json"]  # no temp file left


@pytest.mark.parametrize(
    "content",
    ["not json", '{"version": 99, "files": {}}', '{"version": 1, "files": {"a": {"offset": -1}}}'],
)
def test_invalid_checkpoint_file_is_ignored_and_reported(tmp_path, caplog, content):
    path = tmp_path / "offsets.json"
    path.write_text(content)

    store = JsonFileCheckpointStore(path)

    assert store.get("a") is None
    assert any(r.__dict__.get("event") == "checkpoint.load_failed" for r in caplog.records)


# --- Safety -----------------------------------------------------------------------


def test_source_log_is_never_modified(log, tmp_path):
    append(log, "a\nb\npartial")
    log.chmod(0o444)  # read-only file must be enough
    before = file_state(log)

    collector = LineCollector(log, checkpoint_store=JsonFileCheckpointStore(tmp_path / "o.json"))
    collector.poll()
    collector.commit()
    collector.poll()
    collector.close()

    assert file_state(log) == before


@pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses file permissions")
def test_unreadable_file_is_reported_once_and_retried(log, caplog):
    append(log, "a\n")
    log.chmod(0o000)
    collector = LineCollector(log)

    assert collector.poll() == []
    assert collector.poll() == []
    problems = [r for r in caplog.records if r.__dict__.get("event") == "collector.file_problem"]
    assert len(problems) == 1 and problems[0].levelno == logging.ERROR

    log.chmod(0o644)
    assert texts(collector.poll()) == ["a"]


def test_non_regular_file_is_refused(tmp_path, caplog):
    collector = LineCollector(tmp_path)  # a directory

    assert collector.poll() == []
    assert any(r.__dict__.get("problem") == "not-regular" for r in caplog.records)


def test_closed_collector_cannot_be_polled(log):
    collector = LineCollector(log)
    collector.close()

    with pytest.raises(RuntimeError, match="closed"):
        collector.poll()


# --- Async interface --------------------------------------------------------------


async def test_batches_yield_new_lines_and_commit_on_next_request(log):
    store = MemoryCheckpointStore()
    append(log, "a\n")
    collector = LineCollector(log, checkpoint_store=store, poll_interval=0.01, checkpoint_interval=0)
    batches = collector.batches()

    assert texts(await asyncio.wait_for(anext(batches), 5)) == ["a"]
    assert store.get(checkpoint_key(log)).offset == 0  # not committed while being processed

    append(log, "b\n")
    assert texts(await asyncio.wait_for(anext(batches), 5)) == ["b"]
    assert store.get(checkpoint_key(log)).offset == 2  # first batch committed

    await batches.aclose()
    collector.close()
