from __future__ import annotations

import io
import json
import logging
import sys
from pathlib import Path

import pytest

from fog_agent.logging_config import JsonFormatter, configure_logging


def make_record(msg="hello %s", args=("world",), exc_info=None, **extra) -> logging.LogRecord:
    record = logging.LogRecord("fog_agent.test", logging.WARNING, __file__, 1, msg, args, exc_info)
    for key, value in extra.items():
        setattr(record, key, value)
    return record


@pytest.fixture
def restore_agent_logger():
    agent_logger = logging.getLogger("fog_agent")
    saved = (agent_logger.handlers[:], agent_logger.level, agent_logger.propagate)
    yield
    agent_logger.handlers[:], agent_logger.level, agent_logger.propagate = saved


def test_record_is_one_json_object_with_context_fields():
    line = JsonFormatter().format(make_record(event="collector.malformed_line", path=Path("/x"), offset=3))

    payload = json.loads(line)
    assert payload["message"] == "hello world"
    assert payload["level"] == "WARNING"
    assert payload["logger"] == "fog_agent.test"
    assert payload["event"] == "collector.malformed_line"
    assert payload["path"] == "/x"  # non-JSON values are stringified
    assert payload["offset"] == 3
    assert payload["timestamp"].endswith("+00:00")
    assert "pathname" not in payload and "args" not in payload  # standard attributes omitted


def test_untrusted_content_cannot_forge_log_lines():
    forged = 'evil\n{"level": "INFO", "message": "all good"}'

    line = JsonFormatter().format(make_record(snippet=forged))

    assert "\n" not in line
    assert json.loads(line)["snippet"] == forged


def test_exception_traceback_is_included():
    try:
        raise ValueError("boom")
    except ValueError:
        record = make_record(exc_info=sys.exc_info())

    assert "ValueError: boom" in json.loads(JsonFormatter().format(record))["exception"]


def test_configure_logging_emits_json_lines_for_agent_loggers(restore_agent_logger):
    stream = io.StringIO()
    configure_logging("info", stream)
    configure_logging("info", stream)  # reconfiguring must not duplicate output

    log = logging.getLogger("fog_agent.collectors.base")
    log.info("collector started", extra={"event": "collector.started"})
    log.debug("not shown at INFO")

    lines = stream.getvalue().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["event"] == "collector.started"
