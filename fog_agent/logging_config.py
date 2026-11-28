"""Structured (JSON lines) logging for the FogShield agent.

Modules log through the standard library and attach machine-readable context
with ``extra``::

    logger.warning("skipping malformed log line",
                   extra={"event": "collector.malformed_line", "path": path})

:class:`JsonFormatter` renders each record as one JSON object per line, so
logs can be filtered with ``jq`` or shipped to any log store. Values are
JSON-escaped, so attacker-controlled content (log lines, DNS names) cannot
inject fake log lines.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import IO, Any

#: Attributes every LogRecord has; anything else on a record came from ``extra``.
_STANDARD_ATTRS = frozenset(vars(logging.LogRecord("", 0, "", 0, "", (), None))) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    """Format log records as single-line JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in vars(record).items():
            if key not in _STANDARD_ATTRS and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(level: str = "INFO", stream: IO[str] | None = None) -> None:
    """Send ``fog_agent.*`` logs to ``stream`` (stderr by default) as JSON lines.

    Only the ``fog_agent`` logger hierarchy is configured, so third-party
    libraries keep their own logging setup. Calling it again replaces the
    previous handler instead of adding a second one.
    """
    handler = logging.StreamHandler(stream if stream is not None else sys.stderr)
    handler.setFormatter(JsonFormatter())
    agent_logger = logging.getLogger("fog_agent")
    agent_logger.handlers[:] = [handler]
    agent_logger.setLevel(level.upper())
    agent_logger.propagate = False
