"""Collector for Zeek's ASCII (TSV) logs: conn.log, dns.log, notice.log, weird.log.

Each Zeek log file starts with a metadata block, for example::

    #separator \\x09
    #set_separator  ,
    #empty_field    (empty)
    #unset_field    -
    #path   conn
    #fields ts  uid  id.orig_h  ...
    #types  time  string  addr  ...

Nothing about the layout is hardcoded: the separator, the unset/empty markers
and the column names and types are read from each file's own header, and
every row is mapped to a dict keyed by those column names (the flat dotted
names Zeek itself uses, e.g. ``id.orig_h``). Column order does not matter.

Values are converted by their declared Zeek type:

=====================================  ==================================
Zeek type                              Python value
=====================================  ==================================
``time``, ``interval``, ``double``     ``float`` (``ts`` stays epoch seconds)
``count``, ``int``, ``port``           ``int``
``bool``                               ``True`` / ``False`` (from ``T``/``F``)
``set[...]``, ``vector[...]``          ``list`` of converted elements
anything else (addr, string, enum...)  ``str``, exactly as logged
the ``#unset_field`` marker            ``None``
the ``#empty_field`` marker            ``""`` (or ``[]`` for containers)
=====================================  ==================================

Strings are kept exactly as Zeek escaped them (``\\xNN`` sequences are not
decoded), so control characters from captured traffic never reach our logs or
storage unescaped. Lines that do not match their header are counted, logged
and skipped.

When reading resumes in the middle of a file (after a restart, or with
``start_position="end"``), the header is re-read from the start of that file
before the first row is parsed.

Zeek can also be configured to write JSON logs (``LogAscii::use_json``).
Lines that are JSON objects are accepted as-is, so the collector keeps
working if a node uses that setting.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar, Self

from fog_agent.collectors.base import (
    BaseCollector,
    CheckpointStore,
    FileKey,
    FileTailer,
    MalformedLineError,
    RawLine,
    SourceRecord,
)
from fog_agent.models.events import EventSource

if TYPE_CHECKING:
    from fog_agent.config.settings import Settings

DEFAULT_ZEEK_LOGS: tuple[str, ...] = ("conn", "dns", "notice", "weird")

#: Zeek log names become file names, so only a safe character set is allowed.
_LOG_NAME = re.compile(r"^[a-z0-9_]{1,32}$")
_SAFE_PATH = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_HEX_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})")
#: How much of a file's beginning is read to recover its header when resuming mid-file.
HEADER_SCAN_BYTES = 64 * 1024

_FLOAT_TYPES = frozenset({"time", "interval", "double"})
_INT_TYPES = frozenset({"count", "int", "port"})
_CONTAINER_PREFIXES = ("set[", "vector[")


def _unescape(value: str) -> str:
    return _HEX_ESCAPE.sub(lambda match: chr(int(match.group(1), 16)), value)


@dataclass(slots=True)
class ZeekHeader:
    """Metadata of one Zeek log file. Defaults are Zeek's own defaults."""

    separator: str = "\t"
    set_separator: str = ","
    empty_field: str = "(empty)"
    unset_field: str = "-"
    path: str | None = None
    fields: list[str] | None = None
    types: list[str] | None = None


def apply_header_line(header: ZeekHeader, text: str) -> None:
    """Update ``header`` from one ``#...`` metadata line."""
    if text.startswith("#separator"):
        # The separator line itself uses a space: "#separator \x09".
        separator = _unescape(text[len("#separator") :].lstrip(" \t"))
        if not separator:
            raise MalformedLineError("empty #separator")
        header.separator = separator
        return

    key, _, value = text[1:].partition(header.separator)
    if key in {"set_separator", "empty_field", "unset_field"}:
        if not value:
            raise MalformedLineError(f"empty #{key}")
        setattr(header, key, _unescape(value))
    elif key == "path":
        header.path = value if _SAFE_PATH.match(value) else None
    elif key == "fields":
        if not value:
            raise MalformedLineError("empty #fields")
        header.fields = value.split(header.separator)
        header.types = None  # a new schema starts; its #types line follows
    elif key == "types":
        header.types = value.split(header.separator)
    # #open, #close and unknown metadata carry nothing we need.


def convert_value(raw: str, zeek_type: str, header: ZeekHeader) -> Any:
    """Convert one TSV cell according to its declared Zeek type. Raises ``ValueError``."""
    if raw == header.unset_field:
        return None
    if zeek_type.startswith(_CONTAINER_PREFIXES) and zeek_type.endswith("]"):
        if raw == header.empty_field:
            return []
        element_type = zeek_type[zeek_type.index("[") + 1 : -1]
        return [
            None if item == header.unset_field else _convert_scalar(item, element_type)
            for item in raw.split(header.set_separator)
        ]
    if raw == header.empty_field:
        return ""
    return _convert_scalar(raw, zeek_type)


def _convert_scalar(raw: str, zeek_type: str) -> Any:
    if zeek_type in _FLOAT_TYPES:
        return float(raw)
    if zeek_type in _INT_TYPES:
        return int(raw)
    if zeek_type == "bool":
        if raw == "T":
            return True
        if raw == "F":
            return False
        raise ValueError(f"{raw!r} is not T or F")
    return raw


def parse_data_line(header: ZeekHeader, text: str) -> dict[str, Any]:
    """Map one TSV row to ``{column name: converted value}`` using ``header``."""
    if header.fields is None:
        raise MalformedLineError("data line before any #fields header")
    values = text.split(header.separator)
    if len(values) != len(header.fields):
        raise MalformedLineError(f"expected {len(header.fields)} fields, found {len(values)}")
    types = header.types
    if types is not None and len(types) != len(header.fields):
        raise MalformedLineError(f"#types has {len(types)} entries but #fields has {len(header.fields)}")

    row: dict[str, Any] = {}
    for index, (name, raw) in enumerate(zip(header.fields, values, strict=True)):
        zeek_type = types[index] if types is not None else "string"
        try:
            row[name] = convert_value(raw, zeek_type, header)
        except ValueError:
            raise MalformedLineError(f"field {name!r}: {raw[:40]!r} is not a valid {zeek_type}") from None
    return row


class ZeekCollector(BaseCollector):
    """Reads the selected Zeek logs from the current-logs directory.

    ``SourceRecord.log_type`` is the log's ``#path`` (``conn``, ``dns``...),
    falling back to the file name; ``data`` is the row keyed by column name.
    """

    source: ClassVar[EventSource] = EventSource.ZEEK

    def __init__(
        self,
        log_dir: str | os.PathLike[str],
        *,
        logs: Iterable[str] = DEFAULT_ZEEK_LOGS,
        **options: Any,
    ) -> None:
        names = list(logs)
        if not names:
            raise ValueError("at least one Zeek log must be selected")
        for name in names:
            if not _LOG_NAME.match(name):
                raise ValueError(f"invalid Zeek log name {name!r}")
        self._headers: dict[FileKey, ZeekHeader] = {}
        super().__init__([os.path.join(log_dir, f"{name}.log") for name in names], **options)

    @classmethod
    def from_settings(cls, settings: Settings, checkpoint_store: CheckpointStore) -> Self:
        return cls(
            settings.zeek_log_path,
            logs=settings.zeek_logs,
            checkpoint_store=checkpoint_store,
            start_position=settings.collector_start_position,
            poll_interval=settings.collector_poll_interval,
        )

    def parse_line(self, line: RawLine, tailer: FileTailer) -> SourceRecord | None:
        text = line.data.decode("utf-8", "backslashreplace")
        header = self._header_for(line, tailer)
        if text.startswith("#"):
            apply_header_line(header, text)
            return None
        if header.fields is None and text.startswith("{"):
            return self._json_record(line, text, tailer)
        return self._record(line, header.path or tailer.path.stem, parse_data_line(header, text))

    def _json_record(self, line: RawLine, text: str, tailer: FileTailer) -> SourceRecord:
        try:
            row = json.loads(text)
        except (ValueError, RecursionError):
            raise MalformedLineError("line looks like JSON but is invalid") from None
        if not isinstance(row, dict):
            raise MalformedLineError("expected a JSON object")
        return self._record(line, tailer.path.stem, row)

    def _header_for(self, line: RawLine, tailer: FileTailer) -> ZeekHeader:
        header = self._headers.get(line.key)
        if header is None:
            header = ZeekHeader()
            if line.offset > 0:
                # We started mid-file and never saw its header lines: read them now.
                self._recover_header(header, tailer.read_head(line.key, HEADER_SCAN_BYTES))
            self._headers[line.key] = header
        return header

    @staticmethod
    def _recover_header(header: ZeekHeader, head: bytes) -> None:
        pieces = head.split(b"\n")
        if not head.endswith(b"\n"):
            pieces.pop()  # incomplete last line
        for piece in pieces:
            if not piece.startswith(b"#"):
                break
            try:
                apply_header_line(header, piece.decode("utf-8", "backslashreplace").rstrip("\r"))
            except MalformedLineError:
                continue

    def _after_poll(self) -> None:
        active = set().union(*(tailer.active_keys() for tailer in self._tailers.values()))
        for key in self._headers.keys() - active:
            del self._headers[key]
