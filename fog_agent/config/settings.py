"""Node configuration, loaded from environment variables.

Each fog node is configured entirely through environment variables (or an
env file, as used by systemd's ``EnvironmentFile=``). No values are
hardcoded per node and no secrets are stored here.

Validation enforces the deployment rules at startup rather than at first use:

* ``NODE_IP`` is the address the API binds to. Wildcard (``0.0.0.0``/``::``),
  multicast and public addresses are refused, so the API cannot be exposed
  beyond the private WireGuard network by a configuration mistake.
* Peers must also use non-public addresses, since inter-node traffic is plain
  HTTP until mTLS is added and must stay inside the WireGuard tunnel.
* Peer lists must not contain this node itself or duplicate entries.

Loopback addresses are accepted so several nodes can run on one machine for
development and tests.
"""

from __future__ import annotations

import json
import re
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, IPvAnyAddress, StringConstraints, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from fog_agent.collectors.suricata_collector import DEFAULT_SURICATA_EVENT_TYPES
from fog_agent.collectors.zeek_collector import DEFAULT_ZEEK_LOGS
from fog_agent.communication.schemas import CommunicationConfig
from fog_agent.detection.rules import DetectionConfig
from fog_agent.models.common import NodeId
from fog_agent.models.node import PeerNode
from fog_agent.voting.voting_engine import VotingConfig

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]

#: A Suricata event type or Zeek log name. Restricted to a safe character set
#: because Zeek names become file names (``conn`` -> ``conn.log``): no ``/`` or ``..``.
LogName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{1,32}$")]


def _split_names(value: Any) -> Any:
    """Accept ``a,b,c`` or a JSON list for list-valued settings."""
    if not isinstance(value, str):
        return value
    value = value.strip()
    if value.startswith("["):
        try:
            return json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValueError(f"looks like JSON but is invalid: {exc}") from None
    return [item.strip() for item in value.split(",") if item.strip()]


def _require_unique(values: list[str]) -> list[str]:
    duplicates = sorted({v for v in values if values.count(v) > 1})
    if duplicates:
        raise ValueError(f"listed more than once: {', '.join(duplicates)}")
    return values


def ensure_private_address(address: IPv4Address | IPv6Address, label: str) -> None:
    """Raise ``ValueError`` unless ``address`` is a specific, non-public unicast address."""
    if address.is_unspecified:
        raise ValueError(
            f"{label} {address} is a wildcard address; use this node's WireGuard IP instead"
        )
    if address.is_multicast:
        raise ValueError(f"{label} {address} is a multicast address")
    if address.is_global:
        raise ValueError(
            f"{label} {address} is a public address; FogShield must only be reachable "
            "over the private WireGuard network"
        )


class Settings(BaseSettings):
    """Configuration for one fog node. Field ``foo_bar`` is read from ``FOO_BAR``."""

    model_config = SettingsConfigDict(
        case_sensitive=False,
        env_ignore_empty=True,
        # Nested settings: DETECTION__SUSPICIOUS_DNS__NXDOMAIN_THRESHOLD=20
        env_nested_delimiter="__",
        extra="ignore",
        frozen=True,
    )

    #: Stable identifier of this node, e.g. ``FOG-01``. Used in event and alert identifiers.
    node_id: NodeId
    #: Human-readable name, e.g. ``fog-01-gateway``.
    node_name: Annotated[str, StringConstraints(pattern=r"^[^\x00-\x1f\x7f]{1,64}$")]
    #: This node's WireGuard address. The API binds here and nowhere else.
    node_ip: IPvAnyAddress
    #: Other fog nodes, as ``FOG-02@10.8.0.3:8800,FOG-03@10.8.0.4:8800`` or a JSON list.
    peer_nodes: Annotated[list[PeerNode], NoDecode] = []
    #: Suricata EVE JSON log (read-only).
    suricata_eve_path: Path = Path("/var/log/suricata/eve.json")
    #: Directory holding the current Zeek logs (read-only).
    zeek_log_path: Path = Path("/opt/zeek/logs/current")
    #: Local SQLite database file.
    database_path: Path = Path("/var/lib/fogshield/fogshield.db")
    #: API port. Must be unprivileged because the agent runs as a non-root user.
    api_port: Annotated[int, Field(ge=1024, le=65535)] = 8800
    #: Timeout for each HTTP request to a peer.
    peer_timeout_seconds: Annotated[float, Field(gt=0, le=60)] = 3.0
    log_level: LogLevel = "INFO"
    #: Interface monitored by Suricata/Zeek on this host. Informational only:
    #: the agent never captures traffic itself.
    monitored_interface: (
        Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.:-]{1,15}$")] | None
    ) = None

    # Collection ---------------------------------------------------------------
    #: Saved read offsets of every collected log file. Must be writable by the agent.
    checkpoint_path: Path = Path("/var/lib/fogshield/collector_offsets.json")
    #: Where to start in a log file seen for the first time with no saved offset.
    #: ``end`` avoids importing a large backlog on first deployment. Files that
    #: appear later (after rotation, or created after startup) are always read
    #: from the beginning.
    collector_start_position: Literal["end", "beginning"] = "end"
    #: How often idle collectors check their files for new lines.
    collector_poll_interval: Annotated[float, Field(gt=0, le=60)] = 1.0
    #: Suricata EVE event types to collect, e.g. ``alert,dns,flow``.
    suricata_event_types: Annotated[list[LogName], NoDecode, Field(min_length=1)] = list(
        DEFAULT_SURICATA_EVENT_TYPES
    )
    #: Zeek logs to collect, as names inside ZEEK_LOG_PATH: ``conn`` reads ``conn.log``.
    zeek_logs: Annotated[list[LogName], NoDecode, Field(min_length=1)] = list(DEFAULT_ZEEK_LOGS)
    #: Whether to run each collector (e.g. ``ZEEK_ENABLED=false`` on a node without Zeek).
    suricata_enabled: bool = True
    zeek_enabled: bool = True

    # Node lifecycle ---------------------------------------------------------------
    #: Longest a graceful shutdown may take before remaining work is cancelled.
    shutdown_timeout_seconds: Annotated[float, Field(gt=0, le=300)] = 10.0

    # Browser access (monitoring dashboard) --------------------------------------------
    #: Web origins allowed to read this node's API from a browser (CORS, GET only),
    #: e.g. ``http://127.0.0.1:4200``. Empty (default): no browser may read it.
    api_cors_origins: Annotated[list[str], NoDecode] = [
    "http://127.0.0.1:4200"
]

    # Detection ------------------------------------------------------------------
    #: Rule thresholds, windows and cooldowns. Override single values with
    #: ``DETECTION__<RULE>__<FIELD>``, e.g. ``DETECTION__REPEATED_CONNECTIONS__THRESHOLD=30``.
    detection: DetectionConfig = Field(default_factory=DetectionConfig)

    # Peer communication -----------------------------------------------------------
    #: Retries, backoff, outbox and request limits, e.g. ``COMMUNICATION__MAX_ATTEMPTS=5``.
    communication: CommunicationConfig = Field(default_factory=CommunicationConfig)

    # Collaborative voting ---------------------------------------------------------
    #: Round timeout, quorum and majority, e.g. ``VOTING__ROUND_TIMEOUT_SECONDS=600``.
    #: Every node should use the same values (see docs/voting_protocol.md).
    voting: VotingConfig = Field(default_factory=VotingConfig)

    @field_validator("peer_nodes", mode="before")
    @classmethod
    def _parse_peer_nodes(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        value = value.strip()
        if not value:
            return []
        if value.startswith("["):
            try:
                return json.loads(value)
            except json.JSONDecodeError as exc:
                raise ValueError(f"PEER_NODES looks like JSON but is invalid: {exc}") from None
        return [PeerNode.parse(item) for item in value.split(",") if item.strip()]

    @field_validator("api_cors_origins", mode="before")
    @classmethod
    def _parse_origins(cls, value: Any) -> Any:
        if isinstance(value, str):
            value = value.strip()
            if value.startswith("["):
                return json.loads(value)
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("api_cors_origins")
    @classmethod
    def _check_origins(cls, origins: list[str]) -> list[str]:
        for origin in origins:
            # An origin is scheme://host[:port], nothing more; "*" would let any web page read the API.
            if not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:[0-9]{1,5})?|https?://\[[0-9A-Fa-f:]+\](:[0-9]{1,5})?", origin):
                raise ValueError(f"API_CORS_ORIGINS: {origin!r} is not an origin like http://127.0.0.1:4200")
        return _require_unique(origins)

    @field_validator("log_level", mode="before")
    @classmethod
    def _upper_log_level(cls, value: Any) -> Any:
        return value.strip().upper() if isinstance(value, str) else value

    @field_validator("collector_start_position", mode="before")
    @classmethod
    def _lower_start_position(cls, value: Any) -> Any:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("suricata_event_types", "zeek_logs", mode="before")
    @classmethod
    def _parse_name_lists(cls, value: Any) -> Any:
        return _split_names(value)

    @field_validator("suricata_event_types", "zeek_logs")
    @classmethod
    def _unique_names(cls, value: list[str]) -> list[str]:
        return _require_unique(value)

    @model_validator(mode="after")
    def _check_network_layout(self) -> Settings:
        ensure_private_address(self.node_ip, "NODE_IP")

        own_endpoint = (self.node_ip, self.api_port)
        seen_ids: set[str] = set()
        seen_endpoints: set[tuple[IPv4Address | IPv6Address, int]] = set()
        # Nodes are identified by their source address (communication/auth.py),
        # so every node needs an address of its own, not just a port of its own.
        addresses: dict[IPv4Address | IPv6Address, str] = {self.node_ip: self.node_id}
        for peer in self.peer_nodes:
            ensure_private_address(peer.address, f"peer {peer.node_id} address")
            if peer.node_id == self.node_id:
                raise ValueError(f"PEER_NODES lists this node's own NODE_ID {self.node_id!r}")
            if peer.node_id in seen_ids:
                raise ValueError(f"PEER_NODES lists {peer.node_id!r} more than once")
            endpoint = (peer.address, peer.port)
            if endpoint == own_endpoint:
                raise ValueError(f"peer {peer.node_id} points at this node's own API {peer.base_url}")
            if endpoint in seen_endpoints:
                raise ValueError(f"peer {peer.node_id} reuses another peer's endpoint {peer.base_url}")
            if peer.address in addresses:
                raise ValueError(
                    f"peer {peer.node_id} uses the address {peer.address} of {addresses[peer.address]}: nodes are "
                    "identified by address, so each needs its own (for local tests: 127.0.0.2, 127.0.0.3, ...)"
                )
            seen_ids.add(peer.node_id)
            seen_endpoints.add(endpoint)
            addresses[peer.address] = peer.node_id
        return self

    @property
    def bind_host(self) -> str:
        """Host the API server binds to: always this node's WireGuard IP."""
        return str(self.node_ip)


def load_settings(env_file: str | Path | None = None) -> Settings:
    """Load settings from the environment, optionally layered over ``env_file``.

    Real environment variables take precedence over values in ``env_file``.
    Raises ``FileNotFoundError`` if ``env_file`` is given but does not exist
    (pydantic-settings would otherwise skip it silently and fall back to
    whatever happens to be in the environment), and ``pydantic.ValidationError``
    with a per-field explanation if the configuration is missing or invalid.
    """
    if env_file is not None and not Path(env_file).is_file():
        raise FileNotFoundError(f"configuration file not found: {env_file}")
    return Settings(_env_file=env_file)  # type: ignore[call-arg]
