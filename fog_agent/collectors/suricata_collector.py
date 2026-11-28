"""Collector for Suricata's EVE JSON log (one JSON object per line)."""

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any, ClassVar, Self

from fog_agent.collectors.base import (
    BaseCollector,
    CheckpointStore,
    FileTailer,
    MalformedLineError,
    RawLine,
    SourceRecord,
)
from fog_agent.models.events import EventSource

if TYPE_CHECKING:
    from fog_agent.config.settings import Settings

#: EVE event types collected by default. Others (``stats``, ``netflow``,
#: ``fileinfo``...) are skipped and counted as filtered.
DEFAULT_SURICATA_EVENT_TYPES: tuple[str, ...] = ("alert", "dns", "flow", "http", "tls", "anomaly")


class SuricataCollector(BaseCollector):
    """Reads ``eve.json`` incrementally and yields one record per selected EVE event.

    ``SourceRecord.data`` is the EVE object exactly as Suricata wrote it
    (including its original ``timestamp`` string); ``log_type`` is its
    ``event_type``.
    """

    source: ClassVar[EventSource] = EventSource.SURICATA

    def __init__(
        self,
        eve_path: str | os.PathLike[str],
        *,
        event_types: Iterable[str] = DEFAULT_SURICATA_EVENT_TYPES,
        **options: Any,
    ) -> None:
        self.event_types = frozenset(event_types)
        if not self.event_types:
            raise ValueError("at least one Suricata event type must be selected")
        super().__init__([eve_path], **options)

    @classmethod
    def from_settings(cls, settings: Settings, checkpoint_store: CheckpointStore) -> Self:
        return cls(
            settings.suricata_eve_path,
            event_types=settings.suricata_event_types,
            checkpoint_store=checkpoint_store,
            start_position=settings.collector_start_position,
            poll_interval=settings.collector_poll_interval,
        )

    def parse_line(self, line: RawLine, tailer: FileTailer) -> SourceRecord | None:
        try:
            event = json.loads(line.data)
        except RecursionError:
            raise MalformedLineError("JSON is nested too deeply") from None
        except ValueError as exc:  # JSONDecodeError and invalid UTF-8
            raise MalformedLineError(f"invalid JSON: {exc}") from None

        if not isinstance(event, dict):
            raise MalformedLineError(f"expected a JSON object, found {type(event).__name__}")
        event_type = event.get("event_type")
        if not isinstance(event_type, str) or not event_type:
            raise MalformedLineError("missing or non-string event_type")
        if event_type not in self.event_types:
            self._count_filtered()
            return None
        return self._record(line, event_type, event)
