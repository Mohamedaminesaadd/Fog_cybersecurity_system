from __future__ import annotations

import json
from ipaddress import IPv4Address
from pathlib import Path

import pytest
from pydantic import ValidationError

from fog_agent.config import load_settings
from fog_agent.models import PeerNode

REPO_ROOT = Path(__file__).resolve().parent.parent
NODE_CONFIGS = {
    "FOG-01": (REPO_ROOT / "configs" / "fog-01.env", "10.8.0.1", "eth0"),
    "FOG-02": (REPO_ROOT / "configs" / "fog-02.env", "10.8.0.3", "wlo1"),
    "FOG-03": (REPO_ROOT / "configs" / "fog-03.env", "10.8.0.4", "enp1s0"),
}


# --- Loading valid configuration -------------------------------------------------


def test_minimal_configuration_uses_documented_defaults(settings_from_env):
    settings = settings_from_env()

    assert settings.node_id == "FOG-01"
    assert settings.node_name == "fog-01"
    assert settings.node_ip == IPv4Address("10.8.0.1")
    assert settings.bind_host == "10.8.0.1"
    assert settings.api_port == 8800
    assert settings.suricata_eve_path == Path("/var/log/suricata/eve.json")
    assert settings.zeek_log_path == Path("/opt/zeek/logs/current")
    assert settings.database_path == Path("/var/lib/fogshield/fogshield.db")
    assert settings.peer_timeout_seconds == 3.0
    assert settings.log_level == "INFO"
    assert settings.monitored_interface is None
    assert settings.peer_nodes == [
        PeerNode(node_id="FOG-02", address="10.8.0.3", port=8800),
        PeerNode(node_id="FOG-03", address="10.8.0.4", port=8800),
    ]


def test_every_field_is_read_from_environment(settings_from_env, tmp_path):
    settings = settings_from_env(
        SURICATA_EVE_PATH=str(tmp_path / "eve.json"),
        ZEEK_LOG_PATH=str(tmp_path / "zeek"),
        DATABASE_PATH=str(tmp_path / "fog.db"),
        API_PORT="9100",
        PEER_TIMEOUT_SECONDS="1.5",
        LOG_LEVEL="debug",
        MONITORED_INTERFACE="eth0",
    )

    assert settings.suricata_eve_path == tmp_path / "eve.json"
    assert settings.zeek_log_path == tmp_path / "zeek"
    assert settings.database_path == tmp_path / "fog.db"
    assert settings.api_port == 9100
    assert settings.peer_timeout_seconds == 1.5
    assert settings.log_level == "DEBUG"
    assert settings.monitored_interface == "eth0"


def test_peer_nodes_accepts_json_list(settings_from_env):
    peers = [{"node_id": "FOG-02", "address": "10.8.0.3", "port": 8800}]
    settings = settings_from_env(PEER_NODES=json.dumps(peers))

    assert settings.peer_nodes == [PeerNode(node_id="FOG-02", address="10.8.0.3", port=8800)]


def test_peer_nodes_tolerates_whitespace_and_empty_items(settings_from_env):
    settings = settings_from_env(PEER_NODES=" FOG-02@10.8.0.3:8800 , ,FOG-03@10.8.0.4:8801, ")

    assert [p.node_id for p in settings.peer_nodes] == ["FOG-02", "FOG-03"]
    assert settings.peer_nodes[1].port == 8801


@pytest.mark.parametrize("value", ["", None])
def test_node_without_peers_runs_standalone(settings_from_env, value):
    settings = settings_from_env(PEER_NODES=value)

    assert settings.peer_nodes == []


def test_loopback_is_allowed_for_local_multi_node_development(settings_from_env):
    settings = settings_from_env(
        NODE_IP="127.0.0.1",
        API_PORT="8801",
        PEER_NODES="FOG-02@127.0.0.2:8802,FOG-03@127.0.0.3:8803",
    )

    assert settings.bind_host == "127.0.0.1"
    assert len(settings.peer_nodes) == 2


@pytest.mark.parametrize(
    "peers",
    [
        "FOG-02@127.0.0.1:8802,FOG-03@127.0.0.1:8803",  # every node on one address, different ports
        "FOG-02@10.8.0.3:8800,FOG-03@10.8.0.3:8801",  # two peers on one address
    ],
)
def test_nodes_must_not_share_an_address(settings_from_env, peers):
    # Identity is the source address: shared addresses would make nodes indistinguishable
    # (and used to crash the node at startup instead of failing validation).
    with pytest.raises(ValidationError, match="each needs its own"):
        settings_from_env(NODE_IP="127.0.0.1", API_PORT="8801", PEER_NODES=peers)


def test_real_environment_overrides_env_file(clean_env, tmp_path):
    env_file = tmp_path / "node.env"
    env_file.write_text("NODE_ID=FOG-01\nNODE_NAME=from-file\nNODE_IP=10.8.0.1\n")
    clean_env.setenv("NODE_NAME", "from-env")

    settings = load_settings(env_file)

    assert settings.node_name == "from-env"
    assert settings.node_id == "FOG-01"


def test_missing_env_file_is_an_error_not_a_silent_fallback(settings_from_env, tmp_path):
    settings_from_env()  # ambient variables that a silent fallback would pick up

    with pytest.raises(FileNotFoundError, match="fog-2.env"):
        load_settings(tmp_path / "fog-2.env")


def test_settings_are_immutable(settings_from_env):
    settings = settings_from_env()

    with pytest.raises(ValidationError):
        settings.api_port = 9999


# --- Rejecting unsafe or invalid configuration -----------------------------------


@pytest.mark.parametrize("missing", ["NODE_ID", "NODE_NAME", "NODE_IP"])
def test_required_fields_must_be_set(settings_from_env, missing):
    with pytest.raises(ValidationError, match=missing.lower()):
        settings_from_env(**{missing: None})


@pytest.mark.parametrize(
    ("node_ip", "reason"),
    [
        ("0.0.0.0", "wildcard"),
        ("::", "wildcard"),
        ("8.8.8.8", "public"),
        # IPv4-mapped IPv6 form of a public address. Guards against differences in
        # ipaddress.is_global between Python patch releases on the other nodes.
        ("::ffff:8.8.8.8", "public"),
        ("224.0.0.1", "multicast"),
        ("not-an-ip", "node_ip"),
    ],
)
def test_api_cannot_bind_to_wildcard_public_or_invalid_address(settings_from_env, node_ip, reason):
    with pytest.raises(ValidationError, match=reason):
        settings_from_env(NODE_IP=node_ip, PEER_NODES=None)


@pytest.mark.parametrize("node_id", ["FOG 01", "../etc", "-FOG", "FOG-01\n", "x" * 65])
def test_node_id_must_be_a_safe_identifier(settings_from_env, node_id):
    with pytest.raises(ValidationError, match="node_id"):
        settings_from_env(NODE_ID=node_id)


def test_node_name_rejects_control_characters(settings_from_env):
    with pytest.raises(ValidationError, match="node_name"):
        settings_from_env(NODE_NAME="fog\n01")


@pytest.mark.parametrize("port", ["80", "0", "70000", "abc"])
def test_api_port_must_be_unprivileged_and_valid(settings_from_env, port):
    with pytest.raises(ValidationError, match="api_port"):
        settings_from_env(API_PORT=port)


@pytest.mark.parametrize("timeout", ["0", "-1", "61", "soon"])
def test_peer_timeout_must_be_positive_and_bounded(settings_from_env, timeout):
    with pytest.raises(ValidationError, match="peer_timeout_seconds"):
        settings_from_env(PEER_TIMEOUT_SECONDS=timeout)


def test_log_level_must_be_known(settings_from_env):
    with pytest.raises(ValidationError, match="log_level"):
        settings_from_env(LOG_LEVEL="verbose")


@pytest.mark.parametrize("interface", ["eth0; rm -rf /", "x" * 16])
def test_monitored_interface_must_look_like_an_interface_name(settings_from_env, interface):
    with pytest.raises(ValidationError, match="monitored_interface"):
        settings_from_env(MONITORED_INTERFACE=interface)


@pytest.mark.parametrize(
    "peers",
    [
        "FOG-02",  # no address
        "FOG-02@10.8.0.3",  # no port
        "@10.8.0.3:8800",  # no node id
        "FOG-02@fog-02.example:8800",  # hostname, not an IP
        "FOG-02@10.8.0.3:http",  # non-numeric port
        "FOG-02@10.8.0.3:0",  # port out of range
        "FOG-02@10.8.0.3:70000",  # port out of range
        "FOG 02@10.8.0.3:8800",  # invalid node id
        "FOG-02@fd00::3:8800",  # unbracketed IPv6
        "[not json",  # malformed JSON
    ],
)
def test_malformed_peer_nodes_are_rejected(settings_from_env, peers):
    with pytest.raises(ValidationError, match="peer_nodes"):
        settings_from_env(PEER_NODES=peers)


def test_peer_addresses_must_not_be_public(settings_from_env):
    with pytest.raises(ValidationError, match="public"):
        settings_from_env(PEER_NODES="FOG-02@8.8.8.8:8800")


def test_peer_list_must_not_contain_this_node(settings_from_env):
    with pytest.raises(ValidationError, match="own NODE_ID"):
        settings_from_env(PEER_NODES="FOG-01@10.8.0.9:8800")


def test_peer_must_not_point_at_this_nodes_api(settings_from_env):
    with pytest.raises(ValidationError, match="own API"):
        settings_from_env(PEER_NODES="FOG-02@10.8.0.1:8800")


def test_peer_ids_must_be_unique(settings_from_env):
    with pytest.raises(ValidationError, match="more than once"):
        settings_from_env(PEER_NODES="FOG-02@10.8.0.3:8800,FOG-02@10.8.0.4:8800")


def test_peer_endpoints_must_be_unique(settings_from_env):
    with pytest.raises(ValidationError, match="reuses another peer"):
        settings_from_env(PEER_NODES="FOG-02@10.8.0.3:8800,FOG-03@10.8.0.3:8800")


# --- Collection settings ----------------------------------------------------------


def test_collection_settings_defaults(settings_from_env):
    settings = settings_from_env()

    assert settings.checkpoint_path == Path("/var/lib/fogshield/collector_offsets.json")
    assert settings.collector_start_position == "end"
    assert settings.collector_poll_interval == 1.0
    assert settings.suricata_event_types == ["alert", "dns", "flow", "http", "tls", "anomaly"]
    assert settings.zeek_logs == ["conn", "dns", "notice", "weird"]


def test_collection_lists_accept_comma_separated_or_json(settings_from_env):
    settings = settings_from_env(
        SURICATA_EVENT_TYPES=" alert , dns ,",
        ZEEK_LOGS='["conn", "weird"]',
        COLLECTOR_START_POSITION="BEGINNING",
    )

    assert settings.suricata_event_types == ["alert", "dns"]
    assert settings.zeek_logs == ["conn", "weird"]
    assert settings.collector_start_position == "beginning"


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("ZEEK_LOGS", "../../etc/passwd"),  # would escape ZEEK_LOG_PATH
        ("ZEEK_LOGS", "conn.log"),
        ("ZEEK_LOGS", "conn,dns,conn"),  # would read the same file twice
        ("ZEEK_LOGS", "[]"),
        ("SURICATA_EVENT_TYPES", "alert;dns"),
        ("SURICATA_EVENT_TYPES", "alert,alert"),
        ("COLLECTOR_START_POSITION", "middle"),
        ("COLLECTOR_POLL_INTERVAL", "0"),
        ("COLLECTOR_POLL_INTERVAL", "61"),
    ],
)
def test_invalid_collection_settings_are_rejected(settings_from_env, name, value):
    with pytest.raises(ValidationError, match=name.lower()):
        settings_from_env(**{name: value})


# --- Shipped example configuration ------------------------------------------------


@pytest.mark.parametrize("node_id", sorted(NODE_CONFIGS))
def test_example_node_configs_are_valid(clean_env, node_id):
    path, ip, interface = NODE_CONFIGS[node_id]

    settings = load_settings(path)

    assert settings.node_id == node_id
    assert settings.bind_host == ip
    assert settings.monitored_interface == interface


def test_example_node_configs_form_a_consistent_full_mesh(clean_env):
    loaded = {node_id: load_settings(path) for node_id, (path, _, _) in NODE_CONFIGS.items()}

    for node_id, settings in loaded.items():
        expected = {
            (other.node_id, other.node_ip, other.api_port)
            for other_id, other in loaded.items()
            if other_id != node_id
        }
        actual = {(p.node_id, p.address, p.port) for p in settings.peer_nodes}
        assert actual == expected, f"{node_id} peers do not match the other nodes' configs"


def test_env_example_template_is_valid(clean_env):
    settings = load_settings(REPO_ROOT / ".env.example")

    assert settings.node_id == "FOG-01"
