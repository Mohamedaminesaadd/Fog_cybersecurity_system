#!/usr/bin/env python3
"""Print records collected from a node's Suricata and Zeek logs, as JSON lines.

Read-only and side-effect free: offsets are kept in memory only, so the
agent's checkpoint file is never touched. Must run as a user allowed to read
the logs, e.g. the ``fogshield`` service user:

    sudo -u fogshield .venv/bin/python scripts/collector_preview.py --env-file configs/fog-02.env

To try it without real logs, point it at the synthetic fixtures:

    SURICATA_EVE_PATH=tests/fixtures/suricata/eve.json ZEEK_LOG_PATH=tests/fixtures/zeek \\
        .venv/bin/python scripts/collector_preview.py --env-file configs/fog-02.env --from-beginning
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from fog_agent.collectors import MemoryCheckpointStore, SuricataCollector, ZeekCollector
from fog_agent.config import load_settings
from fog_agent.logging_config import configure_logging


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--env-file", type=Path, required=True, help="node configuration, e.g. configs/fog-02.env")
    parser.add_argument("--source", choices=["suricata", "zeek", "all"], default="all")
    parser.add_argument("--from-beginning", action="store_true", help="read existing content, not only new lines")
    parser.add_argument("--limit", type=int, default=20, help="stop after N records (0 = until Ctrl+C)")
    parser.add_argument("--follow", action="store_true", help="keep waiting for new lines")
    args = parser.parse_args()

    settings = load_settings(args.env_file)
    configure_logging(settings.log_level)
    options = {
        "checkpoint_store": MemoryCheckpointStore(),
        "start_position": "beginning" if args.from_beginning else "end",
    }
    collectors = []
    if args.source in ("suricata", "all"):
        collectors.append(SuricataCollector(settings.suricata_eve_path, event_types=settings.suricata_event_types, **options))
    if args.source in ("zeek", "all"):
        collectors.append(ZeekCollector(settings.zeek_log_path, logs=settings.zeek_logs, **options))

    printed = 0
    try:
        while True:
            for collector in collectors:
                for record in collector.poll():
                    payload = {"source": record.source, "log_type": record.log_type, "data": record.data}
                    print(json.dumps(payload, default=str), flush=True)
                    printed += 1
                    if args.limit and printed >= args.limit:
                        return 0
            if not args.follow:
                break
            time.sleep(settings.collector_poll_interval)
    except KeyboardInterrupt:
        pass
    finally:
        for collector in collectors:
            print(f"# {collector.name}: {collector.stats}", file=sys.stderr)
            collector.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
