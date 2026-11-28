"""Command-line entry point of a FogShield node.

    python -m fog_agent.main --env-file configs/fog-02.env

Every fog node runs this same program with its own configuration; there is
no central orchestrator. The node (:class:`fog_agent.node.FogNode`) collects
its Suricata and Zeek logs, normalises and stores the events, detects
threats locally, shares its alerts with its peers and takes part in their
votes. Its API listens on ``NODE_IP:API_PORT`` only (the WireGuard address,
never ``0.0.0.0``). It keeps detecting when some or all peers are offline.

SIGTERM (``systemctl stop``) and SIGINT (Ctrl+C) stop the node gracefully:
collectors finish their batch, offsets are saved and the database is closed.

Exit codes: 0 after a requested stop, 1 if the node could not start or had
to stop (storage, API socket), 2 if the configuration is invalid.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import signal
import socket
import sys
from pathlib import Path

from pydantic import ValidationError

from fog_agent.config import Settings, load_settings
from fog_agent.logging_config import configure_logging
from fog_agent.node import FogNode, NodeError, monitor_peers
from fog_agent.storage import StorageError

__all__ = ["main", "monitor_peers", "run_node", "run_until_signalled"]

logger = logging.getLogger("fog_agent.main")

STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM)


async def run_node(
    settings: Settings,
    *,
    sockets: list[socket.socket] | None = None,
    stop: asyncio.Event | None = None,
) -> None:
    """Run one node until ``stop`` is set, then shut it down gracefully."""
    await FogNode(settings, sockets=sockets).run(stop)


async def run_until_signalled(settings: Settings) -> None:
    """Run one node until SIGINT or SIGTERM."""
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()

    def request_stop(sig: signal.Signals) -> None:
        if stop.is_set():
            logger.warning("already stopping", extra={"event": "node.signal_repeated", "signal": sig.name})
            return
        logger.info("stop requested", extra={"event": "node.signal", "signal": sig.name})
        stop.set()

    for sig in STOP_SIGNALS:
        loop.add_signal_handler(sig, request_stop, sig)
    try:
        await FogNode(settings).run(stop)
    finally:
        for sig in STOP_SIGNALS:
            loop.remove_signal_handler(sig)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a FogShield fog node.")
    parser.add_argument("--env-file", type=Path, help="node configuration file, e.g. configs/fog-02.env")
    args = parser.parse_args(argv)
    try:
        settings = load_settings(args.env_file)
    except (FileNotFoundError, ValidationError) as exc:
        print(f"invalid configuration: {exc}", file=sys.stderr)
        return 2
    configure_logging(settings.log_level)
    try:
        asyncio.run(run_until_signalled(settings))
    except (StorageError, OSError, NodeError) as exc:
        logger.error("node failed", extra={"event": "node.failed", "error": str(exc)})
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
