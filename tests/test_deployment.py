"""Deployment files: systemd unit, install script, node configurations, dependencies, documentation.

Nothing here installs or runs anything outside temporary directories: the
install script is exercised in dry-run mode only (a real installation needs
network access; it is validated by hand, see docs/deployment.md).
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tomllib
from ipaddress import ip_address, ip_network
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from fog_agent.config import Settings, load_settings
from fog_agent.main import main

REPO = Path(__file__).resolve().parent.parent
UNIT = REPO / "deployment" / "fogshield.service"
INSTALL = REPO / "deployment" / "install.sh"
#: The deployment plan (TASK 9): node, WireGuard address, monitored interface.
PLAN = {"FOG-01": ("10.8.0.1", "eth0"), "FOG-02": ("10.8.0.3", "wlo1"), "FOG-03": ("10.8.0.4", "enp1s0")}


def unit_directives() -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for line in UNIT.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "[")):
            continue
        key, _, value = line.partition("=")
        directives.setdefault(key, []).append(value)
    return directives


# --- systemd unit -------------------------------------------------------------------


def test_service_runs_as_an_unprivileged_user_without_capabilities():
    unit = unit_directives()

    assert unit["User"] == ["fogshield"] and unit["Group"] == ["fogshield"]
    assert unit["CapabilityBoundingSet"] == [""] and unit["AmbientCapabilities"] == [""]
    assert unit["NoNewPrivileges"] == ["yes"]


def test_service_runs_the_installed_agent_with_the_node_configuration():
    unit = unit_directives()
    defaults = Settings.model_fields

    assert unit["ExecStart"] == ["/opt/fogshield/venv/bin/fogshield --env-file /etc/fogshield/fogshield.env"]
    assert unit["StateDirectory"] == ["fogshield"]  # /var/lib/fogshield, owned by the service user
    for field in ("database_path", "checkpoint_path"):
        assert defaults[field].default.parent == Path("/var/lib/fogshield")


def test_service_leaves_time_for_the_graceful_shutdown_and_does_not_loop_on_bad_configuration(tmp_path, clean_env):
    unit = unit_directives()
    timeout = int(unit["TimeoutStopSec"][0].removesuffix("s"))

    assert unit["KillSignal"] == ["SIGTERM"]
    assert timeout >= 2 * Settings.model_fields["shutdown_timeout_seconds"].default
    assert unit["Restart"] == ["on-failure"]
    assert unit["RestartPreventExitStatus"] == ["2"]
    assert main(["--env-file", str(tmp_path / "missing.env")]) == 2  # the code it refers to


def test_service_is_sandboxed_and_its_network_is_the_wireguard_network():
    unit = unit_directives()
    allowed = [ip_network(n) for n in unit["IPAddressAllow"][0].split() if n != "localhost"]

    for key, value in {"ProtectSystem": "strict", "ProtectHome": "yes", "PrivateTmp": "yes",
                       "PrivateDevices": "yes", "MemoryDenyWriteExecute": "yes", "RestrictSUIDSGID": "yes",
                       "IPAddressDeny": "any", "UMask": "0077"}.items():
        assert unit[key] == [value], key
    assert "@system-service" in unit["SystemCallFilter"]
    for address, _ in PLAN.values():
        assert any(ip_address(address) in network for network in allowed)


@pytest.mark.skipif(shutil.which("systemd-analyze") is None, reason="systemd-analyze not available")
def test_unit_syntax_is_accepted_by_systemd(tmp_path):
    # Point ExecStart at an existing program: verify also checks that it is executable.
    unit = tmp_path / "fogshield.service"
    unit.write_text(UNIT.read_text().replace("/opt/fogshield/venv/bin/fogshield", shutil.which("true")))

    result = subprocess.run(["systemd-analyze", "verify", str(unit)], capture_output=True, text=True, timeout=60)

    assert result.returncode == 0, result.stderr
    assert "Unknown" not in result.stderr and "Invalid" not in result.stderr, result.stderr


# --- Install script -----------------------------------------------------------------


def _executable_part(script: str) -> str:
    """The script without comments and without the final instructions printed for the administrator."""
    body = script.split("\ncat <<EOF\n\nDone.")[0]
    return "\n".join(line for line in body.splitlines() if not line.lstrip().startswith("#"))


def test_install_script_never_touches_the_system_outside_its_directories():
    code = _executable_part(INSTALL.read_text())

    for forbidden in ("systemctl", "useradd", "groupadd", "usermod", "setfacl", "chown", "chgrp", "iptables",
                      "nft ", "ufw", "wg ", "wg-quick", "apt", "/etc/systemd", "suricata", "zeek"):
        assert forbidden not in code.lower(), forbidden


def test_install_script_syntax():
    assert subprocess.run(["bash", "-n", str(INSTALL)], capture_output=True).returncode == 0


def _install(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["bash", str(INSTALL), *args], capture_output=True, text=True, timeout=60)


def test_install_dry_run_shows_the_plan_and_changes_nothing(tmp_path):
    result = _install("--node", "FOG-03", "--prefix", str(tmp_path / "opt"), "--config-dir", str(tmp_path / "etc"),
                      "--dry-run")

    assert result.returncode == 0, result.stderr
    assert list(tmp_path.iterdir()) == []  # nothing created
    assert "-m venv" in result.stdout and "requirements.txt" in result.stdout
    assert f"{REPO}/configs/fog-03.env" in result.stdout
    assert "not installed into systemd" in result.stdout and "nothing below was done" in result.stdout


def test_install_keeps_an_existing_configuration(tmp_path):
    (tmp_path / "etc").mkdir()
    existing = tmp_path / "etc" / "fogshield.env"
    existing.write_text("NODE_ID=FOG-03\n# edited by the administrator\n")

    result = _install("--node", "FOG-03", "--prefix", str(tmp_path / "opt"), "--config-dir", str(tmp_path / "etc"),
                      "--dry-run")

    assert "existing configuration kept unchanged" in result.stdout
    copies = [line for line in result.stdout.splitlines() if line.startswith("+ install") and "fog-03.env" in line]
    assert copies == []  # no copy planned
    assert existing.read_text().endswith("edited by the administrator\n")


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ([], "--node is required"),
        (["--node", "FOG-09"], "no configuration for FOG-09"),
        (["--node", "../etc"], "invalid node id"),
        (["--node", "FOG-01", "--prefix", "relative/dir"], "absolute path"),
        (["--node", "FOG-01", "--python", "/nonexistent/python3"], "not found"),
        (["--node", "FOG-01", "--bogus"], "unknown option"),
    ],
)
def test_install_script_refuses_bad_arguments(args, message):
    result = _install(*args, "--dry-run")

    assert result.returncode != 0 and message in result.stderr


# --- Node configurations ------------------------------------------------------------


@pytest.mark.parametrize("node_id", list(PLAN))
def test_node_configuration_matches_the_deployment_plan(clean_env, node_id):
    address, interface = PLAN[node_id]
    settings = load_settings(REPO / "configs" / f"{node_id.lower()}.env")

    assert (settings.node_id, str(settings.node_ip), settings.monitored_interface) == (node_id, address, interface)
    assert settings.api_port == 8800 and settings.bind_host == address  # never a wildcard address
    assert {(p.node_id, str(p.address), p.port) for p in settings.peer_nodes} == {
        (other, PLAN[other][0], 8800) for other in PLAN if other != node_id
    }
    assert settings.database_path.parent == Path("/var/lib/fogshield")  # the unit's StateDirectory


def test_every_setting_is_documented_in_the_template():
    template = (REPO / ".env.example").read_text()

    missing = [name.upper() for name in Settings.model_fields if name.upper() not in template]
    assert missing == []


# --- Dependencies -------------------------------------------------------------------


def _pins(path: Path) -> dict[str, str]:
    pins = {}
    for line in path.read_text().splitlines():
        line = line.split("#")[0].strip()
        if line and not line.startswith("-r"):
            requirement = Requirement(line)
            [specifier] = requirement.specifier
            assert specifier.operator == "==", f"{line} is not pinned"
            pins[canonicalize_name(requirement.name)] = specifier.version
    return pins


def test_requirements_pin_every_dependency_within_the_declared_ranges():
    project = tomllib.loads((REPO / "pyproject.toml").read_text())["project"]
    runtime, dashboard, dev = (_pins(REPO / name) for name in (
        "requirements.txt", "requirements-dashboard.txt", "requirements-dev.txt"))
    extras = project["optional-dependencies"]

    dev_text = (REPO / "requirements-dev.txt").read_text()
    assert "-r requirements.txt" in dev_text and "-r requirements-dashboard.txt" in dev_text
    for declared, pins in ((project["dependencies"], runtime), (extras["dashboard"], dashboard), (extras["dev"], dev)):
        for line in declared:
            requirement = Requirement(line)
            version = pins[canonicalize_name(requirement.name)]
            assert requirement.specifier.contains(version), f"{requirement.name}=={version} outside {line}"
    assert not set(runtime) & set(dev) and not set(runtime) & set(dashboard) and not set(dashboard) & set(dev)
    assert "streamlit" not in runtime  # fog nodes do not install the dashboard


def test_console_scripts_point_at_the_entry_points():
    scripts = tomllib.loads((REPO / "pyproject.toml").read_text())["project"]["scripts"]

    assert scripts == {"fogshield": "fog_agent.main:main", "fogshield-preflight": "fog_agent.preflight:main"}


@pytest.mark.skipif(shutil.which("git") is None or not (REPO / ".git").exists(), reason="not a git checkout")
def test_deployment_files_are_not_ignored_but_local_bundles_are():
    files = ["deployment/fogshield.service", "deployment/install.sh", "requirements.txt", "requirements-dev.txt",
             "requirements-dashboard.txt", "configs/fog-01.env", "docs/deployment.md", ".streamlit/config.toml"]

    tracked = subprocess.run(["git", "check-ignore", *files], cwd=REPO, capture_output=True, text=True)
    ignored = subprocess.run(["git", "check-ignore", "wheelhouse/x.whl", ".env"], cwd=REPO, capture_output=True,
                             text=True)

    assert tracked.stdout == ""
    assert ignored.stdout.split() == ["wheelhouse/x.whl", ".env"]


# --- Documentation ------------------------------------------------------------------


def _slug(heading: str) -> str:
    """GitHub's anchor for a heading."""
    text = re.sub(r"[`*_]", "", heading).strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def _anchors(path: Path) -> set[str]:
    in_code, anchors = False, set()
    for line in path.read_text().splitlines():
        if line.startswith("```"):
            in_code = not in_code
        elif not in_code and line.startswith("#"):
            anchors.add(_slug(line.lstrip("#")))
    return anchors


def test_documentation_links_point_to_existing_files_and_sections():
    documents = [REPO / "README.md", *sorted((REPO / "docs").glob("*.md"))]
    broken = []
    for document in documents:
        text = re.sub(r"```.*?```", "", document.read_text(), flags=re.S)
        for target in re.findall(r"\]\(([^)\s]+)\)", text):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            path_part, _, anchor = target.partition("#")
            path = (document.parent / path_part).resolve() if path_part else document
            if not path.exists():
                broken.append(f"{document.name}: {target} (no such file)")
            elif anchor and path.suffix == ".md" and anchor not in _anchors(path):
                broken.append(f"{document.name}: {target} (no such section)")

    assert broken == []


def test_required_documents_exist():
    for name in ("README.md", ".env.example", ".gitignore", "docs/architecture.md", "docs/deployment.md",
                 "docs/voting_protocol.md", "deployment/fogshield.service", "deployment/install.sh"):
        assert (REPO / name).is_file(), name
    assert "#log-permissions" not in _anchors(REPO / "docs" / "deployment.md")
    assert "log-permissions" in _anchors(REPO / "docs" / "deployment.md")  # linked from preflight messages
