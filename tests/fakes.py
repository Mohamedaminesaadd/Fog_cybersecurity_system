"""Test doubles shared by the communication and voting tests (no real network)."""

from __future__ import annotations

import asyncio

import httpx


class FakeNetwork(httpx.AsyncBaseTransport):
    """Routes requests to node apps by destination address, as if sent from ``sender_ip``.

    ``script[host]`` lists outcomes to produce before reaching the app: an HTTP
    status code, or an exception class (e.g. ``httpx.ReadTimeout``). Requests
    to a host in ``hang`` never get an answer (until cancelled).
    """

    def __init__(self, sender_ip: str, apps: dict[str, object]) -> None:
        self.sender_ip = sender_ip
        self.apps = apps
        self.down: set[str] = set()
        self.hang: set[str] = set()
        self.script: dict[str, list] = {}
        self.requests: list[httpx.Request] = []

    def calls_to(self, host: str) -> int:
        return sum(1 for r in self.requests if r.url.host == host)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        host = request.url.host
        if host in self.hang:
            await asyncio.Event().wait()
        if self.script.get(host):
            outcome = self.script[host].pop(0)
            if isinstance(outcome, int):
                return httpx.Response(outcome, json={"detail": "scripted"}, request=request)
            raise outcome("scripted failure", request=request)
        if host in self.down or host not in self.apps:
            raise httpx.ConnectError("connection refused", request=request)
        transport = httpx.ASGITransport(app=self.apps[host], client=(self.sender_ip, 40000))
        return await transport.handle_async_request(request)
