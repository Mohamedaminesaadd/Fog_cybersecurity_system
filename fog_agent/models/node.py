"""Fog node identity and peer descriptions."""

from __future__ import annotations

from enum import StrEnum
from ipaddress import IPv6Address, ip_address
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress

from fog_agent.models.common import NodeId, UtcDatetime

#: Port a peer's API listens on.
PeerPort = Annotated[int, Field(ge=1, le=65535)]


class PeerNode(BaseModel):
    """Address of another fog node's API, reached over the WireGuard network."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    node_id: NodeId
    address: IPvAnyAddress
    port: PeerPort

    @property
    def base_url(self) -> str:
        host = f"[{self.address}]" if isinstance(self.address, IPv6Address) else str(self.address)
        return f"http://{host}:{self.port}"

    @classmethod
    def parse(cls, spec: str) -> PeerNode:
        """Parse the compact ``NODE_ID@ADDRESS:PORT`` form used in ``PEER_NODES``.

        IPv6 addresses must be bracketed: ``FOG-05@[fd00::5]:8800``.

        Raises ``ValueError`` on malformed input.
        """
        spec = spec.strip()
        node_id, sep, endpoint = spec.partition("@")
        if not sep or not node_id or not endpoint:
            raise ValueError(f"peer {spec!r} is not in NODE_ID@ADDRESS:PORT form")

        host, sep, port = endpoint.rpartition(":")
        if not sep or not host or not port:
            raise ValueError(f"peer {spec!r} is missing a port (NODE_ID@ADDRESS:PORT)")
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        elif ":" in host:
            raise ValueError(f"peer {spec!r}: IPv6 addresses must be bracketed, e.g. [fd00::5]:8800")

        try:
            address = ip_address(host)
        except ValueError:
            raise ValueError(f"peer {spec!r}: {host!r} is not an IP address") from None
        if not port.isdigit():
            raise ValueError(f"peer {spec!r}: port {port!r} is not a number")

        return cls(node_id=node_id, address=address, port=int(port))


class NodeStatus(StrEnum):
    """Reachability of a node as last observed by the local node."""

    ONLINE = "online"
    OFFLINE = "offline"
    UNKNOWN = "unknown"


class NodeInfo(BaseModel):
    """A node as listed by ``GET /nodes``: the local node and each configured peer."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    node_id: NodeId
    address: IPvAnyAddress
    port: PeerPort
    is_self: bool
    status: NodeStatus = NodeStatus.UNKNOWN
    node_name: Annotated[str, Field(max_length=64)] | None = None
    last_seen: UtcDatetime | None = None
    last_error: Annotated[str, Field(max_length=500)] | None = None
