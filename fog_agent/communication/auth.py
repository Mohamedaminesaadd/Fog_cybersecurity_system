"""Identification of the fog node behind an API request.

The endpoints only depend on the :class:`PeerAuthenticator` protocol, so a
stronger mechanism (mTLS client certificates, signed requests) can replace
the current one without changing them.

Current mechanism: source address
---------------------------------
:class:`SourceAddressAuthenticator` maps the TCP source address to a
configured node. This is meaningful only because:

* the API listens on the WireGuard address alone (``NODE_IP``), so requests
  arrive through the tunnel; and
* WireGuard binds each peer's tunnel address to its public key: a packet from
  ``10.8.0.3`` was sent with FOG-02's key, **provided each peer's
  ``AllowedIPs`` is its own /32**.

It is therefore exactly as strong as the WireGuard configuration. It does not
protect against a compromised peer, which can still send false (but
correctly attributed) alerts and votes. HTTP proxy headers such as
``X-Forwarded-For`` are never trusted (see ``api.server_config``).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import TYPE_CHECKING, Protocol

from starlette.requests import Request

from fog_agent.models.node import PeerNode

if TYPE_CHECKING:
    from fog_agent.config.settings import Settings

IPAddress = IPv4Address | IPv6Address


@dataclass(frozen=True, slots=True)
class Caller:
    """The node a request was identified as coming from."""

    node_id: str
    is_self: bool


class PeerAuthenticator(Protocol):
    async def identify(self, request: Request) -> Caller | None:
        """Return the calling node, or ``None`` if it cannot be identified."""


def _canonical(address: IPAddress) -> IPAddress:
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


class SourceAddressAuthenticator:
    """Identifies callers by their WireGuard source address."""

    def __init__(self, self_node_id: str, self_address: IPAddress, peers: Iterable[PeerNode]) -> None:
        nodes: dict[IPAddress, Caller] = {_canonical(self_address): Caller(self_node_id, is_self=True)}
        for peer in peers:
            address = _canonical(peer.address)
            if address in nodes:
                raise ValueError(
                    f"{peer.node_id} and {nodes[address].node_id} share address {address}; identifying "
                    "nodes by source address needs a distinct address per node "
                    "(for local tests use 127.0.0.2, 127.0.0.3, ...)"
                )
            nodes[address] = Caller(peer.node_id, is_self=False)
        self._nodes = nodes

    @classmethod
    def from_settings(cls, settings: Settings) -> SourceAddressAuthenticator:
        return cls(settings.node_id, settings.node_ip, settings.peer_nodes)

    async def identify(self, request: Request) -> Caller | None:
        if request.client is None:
            return None
        try:
            address = ip_address(request.client.host)
        except ValueError:
            return None
        return self._nodes.get(_canonical(address))
