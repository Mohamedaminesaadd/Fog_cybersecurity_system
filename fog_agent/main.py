"""Run a FogShield node: its API and the monitoring of its peers.

    python -m fog_agent.main --env-file configs/fog-02.env

The API listens on ``NODE_IP:API_PORT`` only (the WireGuard address, never
``0.0.0.0``). In the background the node probes its peers' health and
retries messages queued for unreachable peers. The node keeps running when
some or all peers are offline.

Wiring of the collection → normalisation → detection pipeline and of voting
into this runner comes in a later milestone; the components exist and are
tested on their own.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import socket
import sys
from pathlib import Path

import uvicorn
from pydantic import ValidationError

from fog_agent import __version__
from fog_agent.communication import NodeContext, PeerClient, PeerRegistry, create_app, server_config
from fog_agent.config import Settings, load_settings
from fog_agent.logging_config import configure_logging
from fog_agent.storage import Database, StorageError

logger = logging.getLogger("fog_agent.main")


async def monitor_peers(client: PeerClient, interval: float) -> None:
    """Probe peers and flush the outbox every ``interval`` seconds, forever."""
    while True:
        try:
            await client.check_peers()
            await client.flush_outbox()
        except Exception:  # noqa: BLE001 - monitoring must never stop the node
            logger.exception("peer monitoring round failed", extra={"event": "node.monitor_error"})
        await asyncio.sleep(interval)


async def run_node(
    settings: Settings,
    *,
    sockets: list[socket.socket] | None = None,
    stop: asyncio.Event | None = None,
) -> None:
    """Run the node until ``stop`` is set (or the process is interrupted)."""
    database = await Database.from_settings(settings)
    registry = PeerRegistry.from_settings(settings)
    client = PeerClient.from_settings(settings, registry)
    app = create_app(NodeContext.create(settings, database, registry, peer_client=client))
    server = uvicorn.Server(server_config(app, settings))
    monitor = asyncio.create_task(monitor_peers(client, settings.communication.health_check_interval_seconds))

    async def stop_when_asked() -> None:
        if stop is not None:
            await stop.wait()
            server.should_exit = True

    stopper = asyncio.create_task(stop_when_asked())
    logger.info(
        "node starting",
        extra={"event": "node.starting", "node_id": settings.node_id, "version": __version__,
               "listen": f"{settings.bind_host}:{settings.api_port}",
               "peers": [peer.node_id for peer in settings.peer_nodes]},
    )
    try:
        await server.serve(sockets=sockets)
    finally:
        for task in (monitor, stopper):
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        await client.aclose()
        await database.close()
        logger.info("node stopped", extra={"event": "node.stopped", "node_id": settings.node_id})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a FogShield fog node (API and peer monitoring).")
    parser.add_argument("--env-file", type=Path, help="node configuration file, e.g. configs/fog-02.env")
    args = parser.parse_args(argv)
    try:
        settings = load_settings(args.env_file)
    except (FileNotFoundError, ValidationError) as exc:
        print(f"invalid configuration: {exc}", file=sys.stderr)
        return 2
    configure_logging(settings.log_level)
    try:
        asyncio.run(run_node(settings))
    except KeyboardInterrupt:
        pass
    except (StorageError, OSError) as exc:
        logger.error("node failed to start", extra={"event": "node.failed", "error": str(exc)})
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
