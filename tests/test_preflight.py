"""Preflight (read-only deployment checks) tests, on temporary paths and loopback addresses."""

from __future__ import annotations

import os
import socket
from pathlib import Path

import httpx
import pytest

from fog_agent.communication.schemas import HealthReport
from fog_agent.config import Settings
from fog_agent.models.common import utc_now
from fog_agent.preflight import (
    Check,
    Level,
    check_network,
    check_peers,
    check_storage,
    check_suricata,
    check_zeek,
    main,
    render,
    run_checks,
)
from fog_agent.storage import Database

NODE_IP = "127.0.0.9"
as_root = pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses file permissions")


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind((NODE_IP, 0))
        return probe.getsockname()[1]


def make_settings(tmp_path: Path, **overrides) -> Settings:
    zeek = tmp_path / "zeek"
    zeek.mkdir(exist_ok=True)
    fields = dict(
        node_id="FOG-02", node_name="fog-02", node_ip=NODE_IP, api_port=free_port(),
        suricata_eve_path=tmp_path / "suricata" / "eve.json", zeek_log_path=zeek,
        database_path=tmp_path / "state" / "fog.db", checkpoint_path=tmp_path / "state" / "offsets.json",
    )
    return Settings(**(fields | overrides))


def ready_node(tmp_path: Path, **overrides) -> Settings:
    """A node whose logs exist and are readable."""
    settings = make_settings(tmp_path, **overrides)
    settings.suricata_eve_path.parent.mkdir(exist_ok=True)
    settings.suricata_eve_path.write_text("")
    for name in settings.zeek_logs:
        (settings.zeek_log_path / f"{name}.log").write_text("")
    return settings


def named(checks: list[Check]) -> dict[str, Check]:
    return {check.name: check for check in checks}


async def test_a_ready_node_has_no_failure(tmp_path, clean_env):
    checks = named(await run_checks(ready_node(tmp_path), euid=1000))

    assert not [c for c in checks.values() if c.level is Level.FAIL], render(checks.values())
    assert checks["node address"].level is Level.OK and NODE_IP in checks["node address"].detail
    assert checks["suricata log"].level is Level.OK and checks["zeek conn.log"].level is Level.OK
    assert "will be created" in checks["database"].detail
    assert checks["wireguard"].level is Level.INFO and "allowed-ips" in checks["wireguard"].detail


async def test_running_as_root_fails(tmp_path, clean_env):
    checks = named(await run_checks(ready_node(tmp_path), euid=0))

    assert checks["user"].level is Level.FAIL and "unprivileged" in checks["user"].detail


def test_node_address_must_be_assigned_here(tmp_path, clean_env):
    checks = named(check_network(make_settings(tmp_path, node_ip="10.255.255.254")))

    assert checks["node address"].level is Level.FAIL and "WireGuard" in checks["node address"].detail


def test_busy_api_port_is_a_warning(tmp_path, clean_env):
    settings = make_settings(tmp_path)
    with socket.socket() as taken:
        taken.bind((NODE_IP, settings.api_port))
        taken.listen()
        checks = named(check_network(settings))

    assert checks["api port"].level is Level.WARN and "already running" in checks["api port"].detail


def test_unknown_monitored_interface_is_a_warning(tmp_path, clean_env):
    checks = named(check_network(make_settings(tmp_path, monitored_interface="nosuch0")))

    assert checks["monitored interface"].level is Level.WARN


@as_root
def test_unreadable_logs_fail_and_point_to_the_documentation(tmp_path, clean_env):
    settings = ready_node(tmp_path)
    settings.suricata_eve_path.chmod(0)
    locked = tmp_path / "locked"
    locked.mkdir(mode=0)
    zeek_settings = make_settings(tmp_path, zeek_log_path=locked / "current")  # parent cannot be searched
    try:
        suricata = named(check_suricata(settings))
        zeek = named(check_zeek(zeek_settings))
    finally:
        locked.chmod(0o700)

    assert suricata["suricata log"].level is Level.FAIL and "#log-permissions" in suricata["suricata log"].detail
    assert zeek["zeek directory"].level is Level.FAIL and "cannot be opened" in zeek["zeek directory"].detail


@as_root
def test_unlistable_suricata_directory_is_a_warning(tmp_path, clean_env):
    settings = ready_node(tmp_path)
    settings.suricata_eve_path.parent.chmod(0o100)  # search only: eve.json opens, the directory cannot be listed
    try:
        checks = named(check_suricata(settings))
    finally:
        settings.suricata_eve_path.parent.chmod(0o700)

    assert checks["suricata log"].level is Level.OK
    assert checks["suricata directory"].level is Level.WARN and "rotated" in checks["suricata directory"].detail


def test_logs_not_written_yet_are_warnings(tmp_path, clean_env):
    settings = make_settings(tmp_path)
    settings.suricata_eve_path.parent.mkdir()

    suricata = named(check_suricata(settings))
    zeek = named(check_zeek(settings))

    assert suricata["suricata log"].level is Level.WARN and "does not exist yet" in suricata["suricata log"].detail
    assert zeek["zeek directory"].level is Level.OK
    assert {zeek[f"zeek {name}.log"].level for name in settings.zeek_logs} == {Level.WARN}


def test_missing_zeek_directory_fails(tmp_path, clean_env):
    checks = named(check_zeek(make_settings(tmp_path, zeek_log_path=tmp_path / "no-such-dir")))

    assert checks["zeek directory"].level is Level.FAIL and "does not exist" in checks["zeek directory"].detail


def test_disabled_collectors_are_not_checked(tmp_path, clean_env):
    settings = make_settings(tmp_path, suricata_enabled=False, zeek_enabled=False)

    assert [c.level for c in check_suricata(settings) + check_zeek(settings)] == [Level.INFO, Level.INFO]


async def test_database_of_another_node_fails(tmp_path, clean_env):
    settings = make_settings(tmp_path)
    async with await Database.open(settings.database_path, "FOG-01"):
        pass

    checks = named(check_storage(settings))

    assert checks["database"].level is Level.FAIL and "belongs to node 'FOG-01'" in checks["database"].detail


async def test_existing_database_of_this_node_passes(tmp_path, clean_env):
    settings = make_settings(tmp_path)
    async with await Database.open(settings.database_path, "FOG-02"):
        pass

    assert named(check_storage(settings))["database"].level is Level.OK


@as_root
def test_unwritable_state_directory_fails(tmp_path, clean_env):
    settings = make_settings(tmp_path)
    settings.database_path.parent.mkdir(mode=0o500)
    try:
        checks = named(check_storage(settings))
    finally:
        settings.database_path.parent.chmod(0o700)

    assert checks["database"].level is Level.FAIL and checks["offsets"].level is Level.FAIL


@as_root
def test_state_directory_to_be_created_by_systemd_is_a_warning_with_the_fix(tmp_path, clean_env):
    settings = make_settings(tmp_path, database_path=Path("/nonexistent-fogshield/fog.db"))

    check = named(check_storage(settings))["database"]

    assert check.level is Level.WARN and "StateDirectory" in check.detail and "sudo install -d" in check.detail


def _health(node_id: str) -> bytes:
    now = utc_now()
    return HealthReport(node_id=node_id, node_name=node_id.lower(), status="ok", version="0.1.0", started_at=now,
                        checked_at=now, uptime_seconds=1.0, database="ok", peers_online=1,
                        peers_total=2).model_dump_json().encode()


async def test_peer_checks_explain_each_outcome(tmp_path, clean_env):
    settings = make_settings(tmp_path, peer_nodes="FOG-01@10.8.0.1:8800,FOG-03@10.8.0.4:8800,"
                                                  "FOG-04@10.8.0.5:8800,FOG-05@10.8.0.6:8800")
    seen = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, request.headers.get("X-FogShield-Node")))
        host = request.url.host
        if host == "10.8.0.1":
            return httpx.Response(200, content=_health("FOG-01"))
        if host == "10.8.0.4":
            return httpx.Response(403, json={"detail": "caller is not a known fog node"})
        if host == "10.8.0.5":
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(200, content=_health("FOG-09"))

    checks = named(await check_peers(settings, transport=httpx.MockTransport(answer)))

    assert checks["peer FOG-01"].level is Level.OK
    assert checks["peer FOG-03"].level is Level.FAIL and "AllowedIPs" in checks["peer FOG-03"].detail
    assert checks["peer FOG-04"].level is Level.WARN and "unreachable" in checks["peer FOG-04"].detail
    assert checks["peer FOG-05"].level is Level.FAIL and "answers as FOG-09" in checks["peer FOG-05"].detail
    assert {header for _, header in seen} == {"FOG-02"}  # it introduces itself as this node


async def test_a_node_without_peers_is_warned(tmp_path, clean_env):
    assert [c.level for c in await check_peers(make_settings(tmp_path))] == [Level.WARN]


def _env_file(settings: Settings, path: Path) -> Path:
    path.write_text("\n".join([
        f"NODE_ID={settings.node_id}", f"NODE_NAME={settings.node_name}", f"NODE_IP={settings.node_ip}",
        f"API_PORT={settings.api_port}", f"SURICATA_EVE_PATH={settings.suricata_eve_path}",
        f"ZEEK_LOG_PATH={settings.zeek_log_path}", f"DATABASE_PATH={settings.database_path}",
        f"CHECKPOINT_PATH={settings.checkpoint_path}", "",
    ]))
    return path


def test_command_line_exit_codes(tmp_path, clean_env, capsys):
    settings = ready_node(tmp_path)
    env = _env_file(settings, tmp_path / "fog.env")

    assert main(["--env-file", str(tmp_path / "missing.env")]) == 2
    assert main(["--env-file", str(env)]) == 0
    output = capsys.readouterr().out
    assert "preflight for FOG-02" in output and "0 failure(s)" in output
    if os.geteuid() != 0:
        settings.suricata_eve_path.chmod(0)
        assert main(["--env-file", str(env)]) == 1
        assert "[FAIL] suricata log" in capsys.readouterr().out


def test_render_counts_failures_and_warnings():
    text = render([Check("a", Level.OK, "fine"), Check("bb", Level.WARN, "hmm"), Check("c", Level.FAIL, "no")])

    assert text.splitlines() == ["[ OK ] a   fine", "[WARN] bb  hmm", "[FAIL] c   no", "1 failure(s), 1 warning(s)"]
