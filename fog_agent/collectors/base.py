"""Shared collector machinery: incremental, read-only tailing of log files.

Guarantees
----------
* **Read-only.** Log files are opened with ``O_RDONLY`` and read with
  ``os.pread``. Nothing here writes to, truncates, renames or deletes a log.
* **Bounded memory.** Files are read in 64 KiB chunks and a batch holds at most
  ``max_batch_lines`` lines per file. A single line longer than
  ``max_line_bytes`` is skipped (and counted), never buffered in full.
* **Incomplete lines.** Bytes after the last newline are buffered until the
  writer finishes the line, so a record that is half-written when we poll is
  never parsed early.
* **Rotation (rename + create).** When the path starts pointing to a different
  file (device/inode change), the old file is kept open and read to the end
  before it is closed, so lines the sensor writes just before switching files
  are not lost. The new file is read from its beginning.
* **Truncation (copytruncate).** When the file shrinks below the read position
  or its first bytes change, it is read again from the start.
* **Persistent offsets, at-least-once.** After a batch is processed the
  consumer calls :meth:`BaseCollector.commit`; offsets are then saved through a
  :class:`CheckpointStore`. After a restart, reading resumes from the last
  committed offset. A crash between processing and commit replays at most the
  uncommitted batch. Event identifiers are content hashes, so storage can drop
  those replays as duplicates.

Known limitations
-----------------
* Polling, not inotify: new lines are seen within ``poll_interval``.
* A file rotated *and compressed or moved to another directory* while the agent
  was stopped cannot be resumed; its unread tail is lost. A rotated file that
  stays in the same directory (``eve.json.1``) is found and finished.
* A file truncated and rewritten with an identical first kilobyte between two
  polls is indistinguishable from an unchanged file.
"""

from __future__ import annotations

import asyncio
import hashlib
import itertools
import json
import logging
import os
import stat
import sys
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Any, ClassVar, Literal, Protocol, Self

from pydantic import BaseModel, ConfigDict, Field

from fog_agent.models.events import EventSource

logger = logging.getLogger(__name__)

#: Where to start in a file seen for the first time with no saved offset.
StartPosition = Literal["beginning", "end"]

READ_CHUNK_BYTES = 64 * 1024
DEFAULT_MAX_LINE_BYTES = 1024 * 1024
DEFAULT_MAX_BATCH_LINES = 1000
#: Size of the file prefix hashed to recognise a file across restarts and truncations.
FINGERPRINT_BYTES = 1024
#: Malformed lines logged at WARNING per collector; later ones go to DEBUG.
MAX_LOGGED_MALFORMED = 20

_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_generations = itertools.count(1)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def checkpoint_key(path: str | os.PathLike[str]) -> str:
    """Key under which a log file's offset is stored: its absolute path."""
    return os.path.abspath(path)


# --- Records ----------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FileKey:
    """One opened incarnation of a file.

    Device and inode survive renames; ``generation`` changes whenever the
    tailer starts over on the same inode (truncation), so per-file parser
    state (such as Zeek headers) can be keyed on it safely.
    """

    device: int
    inode: int
    generation: int


@dataclass(frozen=True, slots=True)
class RawLine:
    """One complete line read from a log file, without its trailing newline."""

    data: bytes
    path: str
    offset: int
    key: FileKey


@dataclass(frozen=True, slots=True)
class SourceRecord:
    """A parsed sensor record, before normalisation.

    ``data`` holds the sensor's own field names and values (the Suricata EVE
    object, or a Zeek row keyed by its ``#fields``). ``path``, ``inode`` and
    ``offset`` say where the record was read, for tracing and debugging.
    """

    source: EventSource
    log_type: str
    data: dict[str, Any]
    path: str
    inode: int
    offset: int


class MalformedLineError(ValueError):
    """Raised by a parser for a line that cannot be turned into a record."""


# --- Checkpoints ------------------------------------------------------------


class Checkpoint(BaseModel):
    """Saved read position in one log file."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    device: int = Field(ge=0)
    inode: int = Field(ge=0)
    #: Byte offset of the first line not yet committed.
    offset: int = Field(ge=0)
    #: SHA-256 of the first ``fingerprint_size`` bytes, to detect inode reuse and rewrites.
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    fingerprint_size: int = Field(ge=0, le=FINGERPRINT_BYTES)


class CheckpointStore(Protocol):
    """Persistence for :class:`Checkpoint` objects, keyed by log file path."""

    def get(self, key: str) -> Checkpoint | None: ...

    def put_many(self, checkpoints: Mapping[str, Checkpoint]) -> None: ...


class MemoryCheckpointStore:
    """Non-persistent store, for tests and previews."""

    def __init__(self) -> None:
        self._data: dict[str, Checkpoint] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> Checkpoint | None:
        with self._lock:
            return self._data.get(key)

    def put_many(self, checkpoints: Mapping[str, Checkpoint]) -> None:
        with self._lock:
            self._data.update(checkpoints)


class JsonFileCheckpointStore:
    """Checkpoints kept in a small JSON file, replaced atomically on every save.

    The file is written to a temporary name, flushed to disk and renamed over
    the old one, so a crash leaves either the old or the new version, never a
    half-written file. One instance can be shared by several collectors.
    """

    VERSION = 1

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._data = self._load()

    def get(self, key: str) -> Checkpoint | None:
        with self._lock:
            return self._data.get(key)

    def put_many(self, checkpoints: Mapping[str, Checkpoint]) -> None:
        with self._lock:
            self._data.update(checkpoints)
            self._write()

    def _load(self) -> dict[str, Checkpoint]:
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        except OSError as exc:
            logger.error(
                "cannot read collector offsets; starting without them",
                extra={"event": "checkpoint.load_failed", "path": str(self.path), "error": str(exc)},
            )
            return {}
        try:
            document = json.loads(text)
            if document.get("version") != self.VERSION:
                raise ValueError(f"unsupported version {document.get('version')!r}")
            return {key: Checkpoint.model_validate(value) for key, value in document["files"].items()}
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            logger.error(
                "collector offsets file is invalid; starting without it",
                extra={"event": "checkpoint.load_failed", "path": str(self.path), "error": str(exc)},
            )
            return {}

    def _write(self) -> None:
        document = {
            "version": self.VERSION,
            "files": {key: cp.model_dump() for key, cp in sorted(self._data.items())},
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_name(self.path.name + ".tmp")
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, self.path)


# --- File tailing -----------------------------------------------------------


@dataclass(slots=True, eq=False)
class _OpenFile:
    fd: int
    path: str
    key: FileKey
    #: Start of the first line not yet returned (what a checkpoint records).
    offset: int = 0
    #: Bytes read so far; equals ``offset + len(partial)`` unless discarding.
    read_pos: int = 0
    partial: bytearray = field(default_factory=bytearray)
    #: True while skipping the rest of an oversized line.
    discarding: bool = False
    fingerprint: str = _EMPTY_SHA256
    fingerprint_size: int = 0

    def start_at(self, offset: int) -> None:
        self.offset = self.read_pos = offset

    def to_checkpoint(self) -> Checkpoint:
        return Checkpoint(
            device=self.key.device,
            inode=self.key.inode,
            offset=self.offset,
            fingerprint=self.fingerprint,
            fingerprint_size=self.fingerprint_size,
        )


class FileTailer:
    """Incrementally reads complete lines from one log path."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        checkpoint: Checkpoint | None = None,
        start_position: StartPosition = "end",
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    ) -> None:
        self.path = Path(path)
        self.start_position = start_position
        self.max_line_bytes = max_line_bytes
        #: Read position when the path was first opened, if no checkpoint existed.
        self.start_checkpoint: Checkpoint | None = None
        self.rotations = 0
        self.truncations = 0
        self.oversized_lines = 0
        self._checkpoint = checkpoint
        self._first_look = True
        self._first_open = True
        self._current: _OpenFile | None = None
        self._draining: _OpenFile | None = None
        self._problem: str | None = None

    # Public API ---------------------------------------------------------------

    def poll(self, max_lines: int) -> list[RawLine]:
        """Return new complete lines: the rotated file's tail first, then the current file."""
        lines: list[RawLine] = []
        self._refresh(lines)
        if self._draining is not None:
            if not self._read(self._draining, lines, max_lines):
                self._finish_draining(lines)
            elif len(lines) >= max_lines:
                return lines
        if self._current is not None and len(lines) < max_lines:
            self._read(self._current, lines, max_lines)
        return lines

    def checkpoint(self) -> Checkpoint | None:
        """Position after the last line returned from the current file."""
        return self._current.to_checkpoint() if self._current is not None else None

    def read_head(self, key: FileKey, limit: int) -> bytes:
        """First ``limit`` bytes of the open file identified by ``key`` (empty if closed)."""
        for opened in (self._current, self._draining):
            if opened is not None and opened.key == key:
                try:
                    return os.pread(opened.fd, limit, 0)
                except OSError:
                    return b""
        return b""

    def active_keys(self) -> set[FileKey]:
        return {opened.key for opened in (self._current, self._draining) if opened is not None}

    def close(self) -> None:
        for opened in (self._draining, self._current):
            if opened is not None:
                os.close(opened.fd)
        self._current = self._draining = None

    def __del__(self) -> None:
        # Safety net for tailers dropped without close(): raw fds are not GC-managed.
        try:
            self.close()
        except (OSError, AttributeError):
            pass

    # Detecting new, rotated and truncated files ---------------------------------

    def _refresh(self, lines: list[RawLine]) -> None:
        first_look, self._first_look = self._first_look, False
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            if self._current is not None:
                logger.info(
                    "log file disappeared; finishing the copy already open",
                    extra={"event": "collector.file_removed", "path": str(self.path)},
                )
                self._retire_current(lines)
            self._report_problem("missing", logging.INFO, "log file not found; waiting for it to appear")
            return
        except OSError as exc:
            self._report_problem(f"stat:{exc.errno}", logging.ERROR, "cannot access log file", error=str(exc))
            return

        current = self._current
        if current is None:
            self._open_current(start_at_end=first_look and self.start_position == "end")
        elif (st.st_dev, st.st_ino) != (current.key.device, current.key.inode):
            self.rotations += 1
            logger.info(
                "log file rotated; finishing the old file, then reading the new one",
                extra={"event": "collector.rotated", "path": str(self.path)},
            )
            self._retire_current(lines)
            self._open_current(start_at_end=False)
        elif st.st_size < current.read_pos or not self._prefix_unchanged(current):
            self.truncations += 1
            logger.warning(
                "log file truncated or rewritten; reading it again from the start",
                extra={"event": "collector.truncated", "path": str(self.path), "previous_offset": current.offset},
            )
            current.key = FileKey(current.key.device, current.key.inode, next(_generations))
            current.start_at(0)
            current.partial.clear()
            current.discarding = False
            self._update_fingerprint(current)

    def _open_current(self, *, start_at_end: bool) -> None:
        opened = self._open_file(self.path)
        if opened is None:
            return
        current, size = opened
        self._problem = None
        saved, self._checkpoint = self._checkpoint, None

        if saved is not None:
            if self._matches(current, size, saved):
                current.start_at(saved.offset)
                logger.info(
                    "resuming log file from saved offset",
                    extra={"event": "collector.resumed", "path": str(self.path), "offset": saved.offset},
                )
            else:
                logger.info(
                    "saved offset does not match the current file; reading it from the start",
                    extra={"event": "collector.checkpoint_mismatch", "path": str(self.path)},
                )
                if (saved.device, saved.inode) != (current.key.device, current.key.inode):
                    self._resume_rotated_sibling(saved)
        elif start_at_end:
            current.start_at(size)
            # Skip the rest of a line the sensor is still writing.
            current.discarding = size > 0 and os.pread(current.fd, 1, size - 1) != b"\n"

        self._update_fingerprint(current)
        self._current = current
        if self._first_open:
            self._first_open = False
            if saved is None:
                self.start_checkpoint = current.to_checkpoint()

    def _resume_rotated_sibling(self, saved: Checkpoint) -> None:
        """After a restart, finish a rotated file left in the same directory (e.g. ``eve.json.1``)."""
        try:
            with os.scandir(self.path.parent) as entries:
                for entry in entries:
                    if entry.name == self.path.name:
                        continue
                    try:
                        if entry.inode() != saved.inode:
                            continue
                    except OSError:
                        continue
                    opened = self._open_file(Path(entry.path))
                    if opened is None:
                        continue
                    candidate, size = opened
                    if self._matches(candidate, size, saved):
                        candidate.start_at(saved.offset)
                        self._update_fingerprint(candidate)
                        self._draining = candidate
                        logger.info(
                            "resuming rotated log file found next to the current one",
                            extra={"event": "collector.resumed_rotated", "path": entry.path, "offset": saved.offset},
                        )
                        return
                    os.close(candidate.fd)
        except OSError as exc:
            logger.warning(
                "cannot search for the rotated log file",
                extra={"event": "collector.rotated_search_failed", "path": str(self.path), "error": str(exc)},
            )

    def _open_file(self, path: Path) -> tuple[_OpenFile, int] | None:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError as exc:
            self._report_problem(f"open:{exc.errno}", logging.ERROR, "cannot open log file", error=str(exc))
            return None
        try:
            st = os.fstat(fd)
        except OSError:
            os.close(fd)
            return None
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            self._report_problem("not-regular", logging.ERROR, "log path is not a regular file")
            return None
        key = FileKey(st.st_dev, st.st_ino, next(_generations))
        return _OpenFile(fd=fd, path=str(path), key=key), st.st_size

    def _retire_current(self, lines: list[RawLine]) -> None:
        if self._draining is not None:  # rotated twice before the first old file was finished
            self._read(self._draining, lines, sys.maxsize)
            self._finish_draining(lines)
        self._draining, self._current = self._current, None

    def _finish_draining(self, lines: list[RawLine]) -> None:
        old = self._draining
        if old is None:
            return
        if old.partial and not old.discarding:
            # The writer has moved on, so an unterminated last line is final.
            piece, line_offset = bytes(old.partial), old.offset
            old.offset += len(piece)
            old.partial.clear()
            self._emit(old, piece, line_offset, lines)
        os.close(old.fd)
        self._draining = None
        logger.info(
            "finished reading rotated log file",
            extra={"event": "collector.rotated_done", "path": old.path},
        )

    @staticmethod
    def _matches(opened: _OpenFile, size: int, saved: Checkpoint) -> bool:
        if (saved.device, saved.inode) != (opened.key.device, opened.key.inode) or saved.offset > size:
            return False
        try:
            head = os.pread(opened.fd, saved.fingerprint_size, 0)
        except OSError:
            return False
        return len(head) == saved.fingerprint_size and _sha256(head) == saved.fingerprint

    @staticmethod
    def _update_fingerprint(opened: _OpenFile) -> None:
        try:
            head = os.pread(opened.fd, FINGERPRINT_BYTES, 0)
        except OSError:
            return
        opened.fingerprint, opened.fingerprint_size = _sha256(head), len(head)

    @staticmethod
    def _prefix_unchanged(opened: _OpenFile) -> bool:
        try:
            head = os.pread(opened.fd, FINGERPRINT_BYTES, 0)
        except OSError:
            return True
        if len(head) < opened.fingerprint_size or _sha256(head[: opened.fingerprint_size]) != opened.fingerprint:
            return False
        if len(head) > opened.fingerprint_size:  # file grew: fingerprint a longer prefix
            opened.fingerprint, opened.fingerprint_size = _sha256(head), len(head)
        return True

    # Reading lines ------------------------------------------------------------

    def _read(self, opened: _OpenFile, lines: list[RawLine], max_lines: int) -> bool:
        """Read chunks until ``max_lines`` is reached or EOF. Returns True if any bytes were read."""
        got_data = False
        while len(lines) < max_lines:
            try:
                chunk = os.pread(opened.fd, READ_CHUNK_BYTES, opened.read_pos)
            except OSError as exc:
                self._report_problem(f"read:{exc.errno}", logging.ERROR, "cannot read log file", error=str(exc))
                break
            if not chunk:
                break
            got_data = True
            opened.read_pos += len(chunk)
            self._split(opened, chunk, lines, max_lines)
        return got_data

    def _split(self, opened: _OpenFile, chunk: bytes, lines: list[RawLine], max_lines: int) -> None:
        start = 0
        while (newline := chunk.find(b"\n", start)) != -1:
            piece = chunk[start:newline]
            start = newline + 1
            if opened.discarding:
                opened.discarding = False
                opened.offset += len(piece) + 1
                continue
            if opened.partial:
                piece = bytes(opened.partial) + piece
                opened.partial.clear()
            line_offset = opened.offset
            opened.offset += len(piece) + 1
            self._emit(opened, piece, line_offset, lines)
            if len(lines) >= max_lines:
                # Batch full: leave the rest of this chunk unread for the next poll.
                opened.read_pos -= len(chunk) - start
                return

        rest = chunk[start:]
        if opened.discarding:
            opened.offset += len(rest)
            return
        opened.partial += rest
        if len(opened.partial) > self.max_line_bytes:
            self._oversized(opened, opened.offset)
            opened.offset += len(opened.partial)
            opened.partial.clear()
            opened.discarding = True

    def _emit(self, opened: _OpenFile, piece: bytes, offset: int, lines: list[RawLine]) -> None:
        if piece.endswith(b"\r"):
            piece = piece[:-1]
        if len(piece) > self.max_line_bytes:
            self._oversized(opened, offset)
        elif piece.strip():
            lines.append(RawLine(piece, opened.path, offset, opened.key))

    def _oversized(self, opened: _OpenFile, offset: int) -> None:
        self.oversized_lines += 1
        logger.warning(
            "skipping log line longer than the configured limit",
            extra={
                "event": "collector.oversized_line",
                "path": opened.path,
                "offset": offset,
                "max_line_bytes": self.max_line_bytes,
            },
        )

    def _report_problem(self, code: str, level: int, message: str, **details: Any) -> None:
        """Log a persistent problem once, not on every poll."""
        if self._problem != code:
            self._problem = code
            extra = {"event": "collector.file_problem", "path": str(self.path), "problem": code, **details}
            logger.log(level, message, extra=extra)


# --- Collector interface ------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CollectorStats:
    """Counters exposed for health reporting."""

    lines_read: int
    records_emitted: int
    malformed_lines: int
    filtered_records: int
    oversized_lines: int
    rotations: int
    truncations: int
    checkpoint_failures: int


class BaseCollector(ABC):
    """Common interface and machinery for log collectors.

    Subclasses implement :meth:`parse_line`. Consumers either call
    :meth:`poll` and :meth:`commit` themselves, or iterate :meth:`batches`::

        async for records in collector.batches():
            store(records)          # offsets are committed when the next batch is requested

    Collectors only parse; they know nothing about normalisation or detection.
    """

    source: ClassVar[EventSource]

    def __init__(
        self,
        paths: Iterable[str | os.PathLike[str]],
        *,
        checkpoint_store: CheckpointStore | None = None,
        start_position: StartPosition = "end",
        poll_interval: float = 1.0,
        max_batch_lines: int = DEFAULT_MAX_BATCH_LINES,
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
        checkpoint_interval: float = 1.0,
    ) -> None:
        if poll_interval <= 0:
            raise ValueError("poll_interval must be positive")
        if max_batch_lines < 1 or max_line_bytes < 1:
            raise ValueError("max_batch_lines and max_line_bytes must be at least 1")
        self.poll_interval = poll_interval
        self.max_batch_lines = max_batch_lines
        self.checkpoint_interval = checkpoint_interval
        self._store: CheckpointStore = checkpoint_store if checkpoint_store is not None else MemoryCheckpointStore()
        self._lock = threading.Lock()
        self._tailers: dict[str, FileTailer] = {}
        self._committed: dict[str, Checkpoint] = {}
        for path in paths:
            key = checkpoint_key(path)
            if key in self._tailers:
                raise ValueError(f"{path} is listed more than once")
            saved = self._store.get(key)
            if saved is not None:
                self._committed[key] = saved
            self._tailers[key] = FileTailer(
                path, checkpoint=saved, start_position=start_position, max_line_bytes=max_line_bytes
            )
        self._persisted: dict[str, Checkpoint] = dict(self._committed)
        self._last_persist = float("-inf")
        self._lines_read = 0
        self._records_emitted = 0
        self._malformed = 0
        self._filtered = 0
        self._checkpoint_failures = 0
        self._closed = False

    @property
    def name(self) -> str:
        return self.source.value

    @property
    def paths(self) -> list[Path]:
        return [tailer.path for tailer in self._tailers.values()]

    @abstractmethod
    def parse_line(self, line: RawLine, tailer: FileTailer) -> SourceRecord | None:
        """Turn one line into a record, return ``None`` to skip it, or raise :class:`MalformedLineError`."""

    # Polling and committing ---------------------------------------------------

    def poll(self) -> list[SourceRecord]:
        """Read and parse everything new (blocking I/O; :meth:`batches` runs it in a thread)."""
        with self._lock:
            if self._closed:
                raise RuntimeError(f"{self.name} collector is closed")
            records: list[SourceRecord] = []
            new_start = False
            for key, tailer in self._tailers.items():
                lines = tailer.poll(self.max_batch_lines)
                if key not in self._committed and tailer.start_checkpoint is not None:
                    # First run for this file: remember where reading started, so a
                    # crash before the first commit does not skip ahead to the end again.
                    self._committed[key] = tailer.start_checkpoint
                    new_start = True
                self._lines_read += len(lines)
                for line in lines:
                    record = self._parse(line, tailer)
                    if record is not None:
                        records.append(record)
            self._after_poll()
            self._records_emitted += len(records)
            if new_start:
                self._persist(force=True)
            return records

    def commit(self) -> None:
        """Mark every record returned by :meth:`poll` so far as processed and save offsets.

        Saving is throttled to once per ``checkpoint_interval``; :meth:`close`
        saves whatever is still pending.
        """
        with self._lock:
            for key, tailer in self._tailers.items():
                checkpoint = tailer.checkpoint()
                if checkpoint is not None:
                    self._committed[key] = checkpoint
            self._persist(force=False)

    async def batches(self) -> AsyncIterator[list[SourceRecord]]:
        """Yield non-empty batches forever, committing each one when the next is requested."""
        while True:
            records = await asyncio.to_thread(self.poll)
            if records:
                yield records
            await asyncio.to_thread(self.commit)
            if not records:
                await asyncio.sleep(self.poll_interval)

    def close(self) -> None:
        """Save committed offsets and close all files. Uncommitted records will be read again."""
        with self._lock:
            if self._closed:
                return
            self._persist(force=True)
            for tailer in self._tailers.values():
                tailer.close()
            self._closed = True

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    @property
    def stats(self) -> CollectorStats:
        with self._lock:
            tailers = self._tailers.values()
            return CollectorStats(
                lines_read=self._lines_read,
                records_emitted=self._records_emitted,
                malformed_lines=self._malformed,
                filtered_records=self._filtered,
                oversized_lines=sum(t.oversized_lines for t in tailers),
                rotations=sum(t.rotations for t in tailers),
                truncations=sum(t.truncations for t in tailers),
                checkpoint_failures=self._checkpoint_failures,
            )

    # Helpers for subclasses ---------------------------------------------------

    def _record(self, line: RawLine, log_type: str, data: dict[str, Any]) -> SourceRecord:
        return SourceRecord(
            source=self.source,
            log_type=log_type,
            data=data,
            path=line.path,
            inode=line.key.inode,
            offset=line.offset,
        )

    def _count_filtered(self) -> None:
        self._filtered += 1

    def _after_poll(self) -> None:
        """Hook run after each poll, under the collector lock."""

    # Internals ----------------------------------------------------------------

    def _parse(self, line: RawLine, tailer: FileTailer) -> SourceRecord | None:
        try:
            return self.parse_line(line, tailer)
        except MalformedLineError as exc:
            self._report_malformed(line, str(exc))
        except Exception:  # noqa: BLE001 - one bad line must never stop collection
            self._report_malformed(line, "unexpected parser error", exc_info=True)
        return None

    def _report_malformed(self, line: RawLine, reason: str, *, exc_info: bool = False) -> None:
        self._malformed += 1
        extra = {
            "event": "collector.malformed_line",
            "collector": self.name,
            "path": line.path,
            "offset": line.offset,
            "reason": reason,
            "snippet": line.data[:120].decode("utf-8", "backslashreplace"),
        }
        if self._malformed <= MAX_LOGGED_MALFORMED:
            logger.warning("skipping malformed log line", extra=extra, exc_info=exc_info)
            if self._malformed == MAX_LOGGED_MALFORMED:
                logger.warning(
                    "further malformed lines are only counted and logged at DEBUG level",
                    extra={"event": "collector.malformed_suppressed", "collector": self.name},
                )
        else:
            logger.debug("skipping malformed log line", extra=extra, exc_info=exc_info)

    def _persist(self, *, force: bool) -> None:
        changed = {key: cp for key, cp in self._committed.items() if self._persisted.get(key) != cp}
        if not changed:
            return
        now = time.monotonic()
        if not force and now - self._last_persist < self.checkpoint_interval:
            return
        try:
            self._store.put_many(changed)
        except OSError as exc:
            self._checkpoint_failures += 1
            logger.error(
                "cannot save collector offsets; collection continues",
                extra={"event": "collector.checkpoint_failed", "collector": self.name, "error": str(exc)},
            )
            return
        self._persisted.update(changed)
        self._last_persist = now
