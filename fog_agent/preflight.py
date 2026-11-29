"""Read-only checks before running a node.

    sudo -u fogshield /opt/fogshield/venv/bin/fogshield-preflight \\
        --env-file /etc/fogshield/fogshield.env --check-peers

Run it as the user the agent runs as: it checks what *that* user can read and
write. It changes nothing. It opens files read-only, binds sockets only to
see whether the address is usable (and closes them at once), runs
``ip -o addr show`` and ``timedatectl show``, and with ``--check-peers`` sends
one ``GET /health`` to each peer.

Exit codes: 0 no failure (warnings are possible), 1 at least one failure,
2 invalid configuration.
"""

from __future__ import annotations

import argparse
import asyncio
import errno
import getpass
import os
import socket
import sqlite3
import stat
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import httpx
from pydantic import ValidationError

from fog_agent import __version__
from fog_agent.communication.schemas import NODE_HEADER, HealthReport
from fog_agent.config.settings import Settings, load_settings
from fog_agent.storage.database import MIN_SQLITE_VERSION

PERMISSIONS_DOC = "docs/deployment.md#log-permissions"


class Level(StrEnum):
    OK = "ok"
    INFO = "info"
    WARN = "warn"
    FAIL = "fail"


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    level: Level
    detail: str


def _ok(name: str, detail: str) -> Check:
    return Check(name, Level.OK, detail)


def _info(name: str, detail: str) -> Check:
    return Check(name, Level.INFO, detail)


def _warn(name: str, detail: str) -> Check:
    return Check(name, Level.WARN, detail)


def _fail(name: str, detail: str) -> Check:
    return Check(name, Level.FAIL, detail)


# --- Individual checks ----------------------------------------------------------------


def check_runtime() -> list[Check]:
    python = ".".join(map(str, sys.version_info[:3]))
    checks = [_ok("python", f"Python {python}") if sys.version_info >= (3, 12)
              else _fail("python", f"Python {python}; 3.12 or newer is required")]
    sqlite_needed = ".".join(map(str, MIN_SQLITE_VERSION))
    if sqlite3.sqlite_version_info >= MIN_SQLITE_VERSION:
        checks.append(_ok("sqlite", f"SQLite {sqlite3.sqlite_version}"))
    else:
        checks.append(_fail("sqlite", f"SQLite {sqlite3.sqlite_version}; {sqlite_needed} or newer is required"))
    return checks


def check_user(euid: int) -> list[Check]:
    if euid == 0:
        return [_fail("user", "running as root: the agent must run as an unprivileged user (e.g. fogshield), "
                              "and this check must too, to test that user's permissions")]
    return [_ok("user", f"running as {getpass.getuser()} (uid {euid}), not root")]


def _interface_of(address: str) -> str | None:
    """Name of the interface holding ``address``, from ``ip -o addr show`` (if available)."""
    try:
        output = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True, timeout=5,
                                check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[3].split("/")[0] == address:
            return fields[1]
    return None


def check_network(settings: Settings) -> list[Check]:
    host, port = settings.bind_host, settings.api_port
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as probe:
        try:
            probe.bind((host, 0))
        except OSError as exc:
            return [_fail("node address", f"NODE_IP {host} is not assigned to this machine ({exc.strerror}); "
                                          "is the WireGuard interface up?")]
    interface = _interface_of(host)
    checks = [_ok("node address", f"{host} is assigned to this machine"
                  + (f" (interface {interface})" if interface else ""))]
    with socket.socket(family, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((host, port))
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE:
                checks.append(_warn("api port", f"{host}:{port} is in use: FogShield is already running, "
                                                "or another program holds the port"))
            else:
                checks.append(_fail("api port", f"cannot listen on {host}:{port}: {exc.strerror}"))
        else:
            checks.append(_ok("api port", f"{host}:{port} is free; the API listens on this address only"))
    if settings.monitored_interface:
        try:
            socket.if_nametoindex(settings.monitored_interface)
        except OSError:
            checks.append(_warn("monitored interface", f"{settings.monitored_interface} does not exist on this "
                                                       "machine (MONITORED_INTERFACE is informational only)"))
        else:
            checks.append(_ok("monitored interface", f"{settings.monitored_interface} exists"))
    checks.append(_info("wireguard", "as root, check that each peer has only its own /32: sudo wg show "
                                     f"{interface or '<interface>'} allowed-ips (docs/communication.md)"))
    return checks


def _probe(path: Path) -> str:
    """``dir``, ``file``, ``missing`` or ``denied``, without raising.

    (``Path.exists()`` raises ``PermissionError`` when a parent directory
    cannot be searched, which is exactly the case to report.)
    """
    try:
        mode = os.stat(path).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return "missing"
    except OSError:
        return "denied"
    return "dir" if stat.S_ISDIR(mode) else "file"


def _readable_file(name: str, path: Path, *, missing: str) -> Check:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except FileNotFoundError:
        if _probe(path.parent) == "dir":
            return _warn(name, f"{path} does not exist yet ({missing})")
        return _fail(name, f"{path.parent} does not exist or cannot be searched by this user ({PERMISSIONS_DOC})")
    except PermissionError:
        return _fail(name, f"permission denied reading {path}: grant this user read access ({PERMISSIONS_DOC})")
    except OSError as exc:
        return _fail(name, f"cannot open {path}: {exc.strerror}")
    try:
        regular = stat.S_ISREG(os.fstat(fd).st_mode)
    finally:
        os.close(fd)
    return _ok(name, f"{path} is readable") if regular else _fail(name, f"{path} is not a regular file")


def _listable(path: Path) -> bool:
    try:
        with os.scandir(path):
            return True
    except OSError:
        return False


def check_suricata(settings: Settings) -> list[Check]:
    if not settings.suricata_enabled:
        return [_info("suricata", "collector disabled (SURICATA_ENABLED=false)")]
    path = settings.suricata_eve_path
    checks = [_readable_file("suricata log", path, missing="is Suricata writing EVE JSON to this path?")]
    if _probe(path.parent) == "dir" and not _listable(path.parent):
        checks.append(_warn("suricata directory", f"{path.parent} cannot be listed: a rotated eve.json will not "
                                                  "be found, so the end of a file rotated while the agent is "
                                                  f"stopped can be missed ({PERMISSIONS_DOC})"))
    return checks


def check_zeek(settings: Settings) -> list[Check]:
    if not settings.zeek_enabled:
        return [_info("zeek", "collector disabled (ZEEK_ENABLED=false)")]
    directory = settings.zeek_log_path
    if not _listable(directory):
        found = _probe(directory)
        reason = {"missing": "does not exist", "file": "is not a directory"}.get(found, "cannot be opened by this user")
        return [_fail("zeek directory", f"{directory} {reason} ({PERMISSIONS_DOC})")]
    resolved = directory.resolve()
    shown = f"{directory} (-> {resolved})" if resolved != directory else str(directory)
    checks = [_ok("zeek directory", f"{shown} can be listed")]
    for name in settings.zeek_logs:
        checks.append(_readable_file(f"zeek {name}.log", directory / f"{name}.log",
                                     missing="normal until Zeek sees that kind of traffic"))
    return checks


def _writable_location(name: str, path: Path) -> Check | None:
    """Problem with creating ``path``, or ``None`` if it can be created (or written) by this user."""
    parent = path.parent
    found = _probe(parent)
    if found == "dir":
        if os.access(parent, os.W_OK | os.X_OK):
            return None
        return _fail(name, f"{parent} is not writable by this user")
    if found == "missing":
        ancestor = next((p for p in parent.parents if _probe(p) == "dir"), None)
        if ancestor is not None and os.access(ancestor, os.W_OK | os.X_OK):
            return None
    return _warn(name, f"{parent} does not exist or cannot be reached by this user. The systemd unit creates "
                       "/var/lib/fogshield (StateDirectory); for a manual run: "
                       f"sudo install -d -o fogshield -g fogshield -m 0750 {parent}")


def check_storage(settings: Settings) -> list[Check]:
    checks = []
    database = settings.database_path
    if _probe(database) == "file":
        problem = _writable_location("database", database)
        if problem is None and not os.access(database, os.R_OK | os.W_OK):
            problem = _fail("database", f"{database} exists but this user cannot read and write it")
        if problem is None:
            problem = _database_owner_problem(database, settings.node_id)
        checks.append(problem or _ok("database", f"{database} belongs to {settings.node_id} and is writable"))
    else:
        checks.append(_writable_location("database", database)
                      or _ok("database", f"{database} will be created (mode 0600)"))
    checkpoint = settings.checkpoint_path
    problem = _writable_location("offsets", checkpoint)
    if problem is None and _probe(checkpoint) == "file" and not os.access(checkpoint, os.R_OK | os.W_OK):
        problem = _fail("offsets", f"{checkpoint} exists but this user cannot read and write it")
    checks.append(problem or _ok("offsets", f"{checkpoint} can be written"))
    return checks


def _database_owner_problem(path: Path, node_id: str) -> Check | None:
    try:
        with sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True) as connection:
            row = connection.execute("SELECT value FROM meta WHERE key = 'node_id'").fetchone()
    except sqlite3.Error as exc:
        return _fail("database", f"{path} is not a FogShield database ({exc})")
    owner = row[0] if row else None
    if owner != node_id:
        return _fail("database", f"{path} belongs to node {owner!r}, not {node_id!r}")
    return None


def check_clock() -> list[Check]:
    try:
        result = subprocess.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
                                capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return [_info("clock", "cannot tell whether the clock is synchronised (no timedatectl)")]
    value = result.stdout.strip()
    if value == "yes":
        return [_ok("clock", "synchronised (NTP)")]
    if value == "no":
        return [_warn("clock", "not synchronised: voting deadlines and timestamps compare clocks across nodes")]
    return [_info("clock", "cannot tell whether the clock is synchronised")]


async def check_peers(settings: Settings, *, transport: httpx.AsyncBaseTransport | None = None) -> list[Check]:
    if not settings.peer_nodes:
        return [_warn("peers", "no PEER_NODES: this node will work alone")]
    checks = []
    async with httpx.AsyncClient(
        transport=transport or httpx.AsyncHTTPTransport(local_address=settings.bind_host, retries=0),
        timeout=settings.peer_timeout_seconds, trust_env=False, follow_redirects=False,
        headers={NODE_HEADER: settings.node_id, "User-Agent": f"FogShield-preflight/{__version__}"},
    ) as client:
        for peer in settings.peer_nodes:
            name = f"peer {peer.node_id}"
            try:
                response = await client.get(peer.base_url + "/health")
            except httpx.HTTPError as exc:
                kind = "timeout" if isinstance(exc, httpx.TimeoutException) else "connection failed"
                checks.append(_warn(name, f"{peer.base_url} unreachable ({kind}): not started yet, offline, "
                                          "firewall, or WireGuard"))
                continue
            if response.status_code == 403:
                checks.append(_fail(name, f"{peer.base_url} refuses this node (403): is {settings.node_id}@"
                                          f"{settings.bind_host} in that node's PEER_NODES, and does its "
                                          f"WireGuard AllowedIPs map {settings.bind_host}/32 to this node?"))
                continue
            if response.status_code != 200:
                checks.append(_warn(name, f"{peer.base_url} answered HTTP {response.status_code}"))
                continue
            try:
                report = HealthReport.model_validate_json(response.content)
            except ValidationError:
                checks.append(_fail(name, f"{peer.base_url} is not a FogShield node"))
                continue
            if report.node_id != peer.node_id:
                checks.append(_fail(name, f"{peer.base_url} answers as {report.node_id}, not {peer.node_id}"))
            else:
                checks.append(_ok(name, f"{peer.base_url} answers (status {report.status}, version {report.version})"))
    return checks


async def run_checks(
    settings: Settings,
    *,
    peers: bool = False,
    transport: httpx.AsyncBaseTransport | None = None,
    euid: int | None = None,
) -> list[Check]:
    checks = [
        *check_runtime(),
        *check_user(os.geteuid() if euid is None else euid),
        _ok("configuration", f"{settings.node_id} ({settings.node_name}), "
                             f"peers: {', '.join(p.node_id for p in settings.peer_nodes) or 'none'}"),
        *check_network(settings),
        *check_suricata(settings),
        *check_zeek(settings),
        *check_storage(settings),
        *check_clock(),
    ]
    if peers:
        checks.extend(await check_peers(settings, transport=transport))
    return checks


# --- Command line -------------------------------------------------------------------


_MARKS = {Level.OK: " OK ", Level.INFO: "INFO", Level.WARN: "WARN", Level.FAIL: "FAIL"}


def render(checks: Iterable[Check]) -> str:
    checks = list(checks)
    width = max((len(check.name) for check in checks), default=0)
    lines = [f"[{_MARKS[check.level]}] {check.name:<{width}}  {check.detail}" for check in checks]
    failures = sum(check.level is Level.FAIL for check in checks)
    warnings = sum(check.level is Level.WARN for check in checks)
    lines.append(f"{failures} failure(s), {warnings} warning(s)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only checks before running a FogShield node.")
    parser.add_argument("--env-file", type=Path, help="node configuration, e.g. /etc/fogshield/fogshield.env")
    parser.add_argument("--check-peers", action="store_true", help="also send GET /health to each peer")
    args = parser.parse_args(argv)
    try:
        settings = load_settings(args.env_file)
    except (FileNotFoundError, ValidationError) as exc:
        print(f"invalid configuration: {exc}", file=sys.stderr)
        return 2
    checks = asyncio.run(run_checks(settings, peers=args.check_peers))
    print(f"FogShield {__version__} preflight for {settings.node_id}"
          + (f" using {args.env_file}" if args.env_file else ""))
    print(render(checks))
    return 1 if any(check.level is Level.FAIL for check in checks) else 0


if __name__ == "__main__":
    sys.exit(main())
