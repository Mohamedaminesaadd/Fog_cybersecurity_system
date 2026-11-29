"""Backend support for the browser dashboard: CORS allow-list, Host check, event timeline, severity counts.

These are read-only, opt-in additions to the node API (docs/frontend.md):
nothing changes for nodes that do not configure API_CORS_ORIGINS.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest
from pydantic import ValidationError

from fog_agent.communication import NodeContext, PeerRegistry, create_app
from fog_agent.config import Settings
from fog_agent.storage import AlertRepository, Database, EventRepository
from tests.factories import make_alert, make_event

NOW = datetime(2026, 11, 28, 15, 30, tzinfo=UTC)
ORIGIN = "http://127.0.0.1:4200"


@pytest.fixture
async def node(tmp_path, clean_env):
    databases = []

    async def build(**overrides):
        settings = Settings(node_id="FOG-01", node_name="fog-01", node_ip="10.8.0.1",
                            peer_nodes="FOG-02@10.8.0.3:8800,FOG-03@10.8.0.4:8800",
                            database_path=tmp_path / f"{len(databases)}.db", **overrides)
        database = await Database.open(settings.database_path, "FOG-01", clock=lambda: NOW)
        databases.append(database)
        app = create_app(NodeContext.create(settings, database, PeerRegistry.from_settings(settings),
                                            clock=lambda: NOW))
        return app, database

    yield build
    for database in databases:
        await database.close()


def browser(app, *, from_ip: str = "10.8.0.3") -> httpx.AsyncClient:
    """A browser on FOG-02 (its requests leave from 10.8.0.3) reading FOG-01's API."""
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(from_ip, 50000)),
                             base_url="http://10.8.0.1:8800")


# --- CORS -----------------------------------------------------------------------------


async def test_without_configured_origins_no_browser_may_read_the_api(node):
    app, _ = await node()

    async with browser(app) as client:
        response = await client.get("/health", headers={"Origin": ORIGIN})

    assert response.status_code == 200 and "access-control-allow-origin" not in response.headers


async def test_configured_origins_may_read_with_get_only(node):
    app, _ = await node(api_cors_origins=[ORIGIN])

    async with browser(app) as client:
        allowed = await client.get("/health", headers={"Origin": ORIGIN})
        other = await client.get("/health", headers={"Origin": "http://evil.example"})
        preflight_post = await client.options("/votes", headers={
            "Origin": ORIGIN, "Access-Control-Request-Method": "POST"})
        preflight_get = await client.options("/alerts", headers={
            "Origin": ORIGIN, "Access-Control-Request-Method": "GET"})

    assert allowed.headers["access-control-allow-origin"] == ORIGIN
    assert "access-control-allow-credentials" not in allowed.headers  # no cookies, no credentials
    assert "access-control-allow-origin" not in other.headers  # the browser hides the answer from that page
    assert preflight_post.status_code == 400  # browsers will not send POST /votes from the dashboard
    assert preflight_get.status_code == 200 and "GET" in preflight_get.headers["access-control-allow-methods"]


async def test_cors_never_bypasses_caller_identity(node):
    app, _ = await node(api_cors_origins=[ORIGIN])

    async with browser(app, from_ip="10.8.0.99") as client:  # not a fog node
        refused = await client.get("/alerts", headers={"Origin": ORIGIN})

    assert refused.status_code == 403  # readable by the dashboard, so it can show why
    assert refused.headers["access-control-allow-origin"] == ORIGIN
    assert refused.json() == {"detail": "caller is not a known fog node"}


async def test_web_pages_cannot_make_a_node_submit_anything(node):
    # A page open in FOG-01's own browser: its requests leave from 10.8.0.1 (the node itself).
    app, _ = await node(api_cors_origins=[ORIGIN])
    alert_id = "a" * 64

    async with browser(app, from_ip="10.8.0.1") as page:
        forged = await page.post(f"/alerts/{alert_id}/rounds", headers={"Origin": "http://evil.example"})
        from_dashboard = await page.post(f"/alerts/{alert_id}/rounds", headers={"Origin": ORIGIN})
        read = await page.get("/health", headers={"Origin": ORIGIN})
    async with browser(app, from_ip="10.8.0.1") as operator:  # curl on the node: no Origin header
        direct = await operator.post(f"/alerts/{alert_id}/rounds")

    assert forged.status_code == from_dashboard.status_code == 403  # even an allowed origin only reads
    assert forged.json() == {"detail": "web pages may only read this API"}
    assert read.status_code == 200
    assert direct.status_code == 404  # reaches the endpoint (no such alert): the operator path still works


@pytest.mark.parametrize("origins", ["*", "http://127.0.0.1:4200/", "http://127.0.0.1:4200/app", "ftp://host",
                                     "127.0.0.1:4200", "http://a, http://a"])
def test_invalid_origins_are_refused(settings_from_env, origins):
    with pytest.raises(ValidationError, match="API_CORS_ORIGINS|more than once"):
        settings_from_env(API_CORS_ORIGINS=origins)


def test_origins_come_from_the_environment(settings_from_env):
    settings = settings_from_env(API_CORS_ORIGINS="http://127.0.0.1:4200, http://localhost:4200")

    assert settings.api_cors_origins == ["http://127.0.0.1:4200", "http://localhost:4200"]
    assert settings_from_env(API_CORS_ORIGINS=None).api_cors_origins == []


# --- Event timeline -----------------------------------------------------------------------


async def test_event_timeline_counts_events_per_hour_and_sensor(node):
    app, database = await node()
    events = [
        make_event(timestamp=NOW - timedelta(minutes=10), raw_event={"n": 1}),
        make_event(timestamp=NOW - timedelta(minutes=20), raw_event={"n": 2}),
        make_event(timestamp=NOW - timedelta(minutes=20), source="zeek", event_type="zeek.conn", severity=None,
                   raw_event={"n": 3}),
        make_event(timestamp=NOW - timedelta(hours=2), raw_event={"n": 4}),
        make_event(timestamp=NOW - timedelta(hours=30), raw_event={"n": 5}),  # outside 24 h
    ]
    await EventRepository(database).add_many(events)

    async with browser(app) as client:
        timeline = (await client.get("/events/timeline")).json()
        short = (await client.get("/events/timeline", params={"hours": 1})).json()
        invalid = [await client.get("/events/timeline", params={"hours": h}) for h in (0, 169)]

    assert timeline["node_id"] == "FOG-01" and timeline["since"] == "2026-11-27T16:00:00Z"
    assert [(b["hour"], b["source"], b["count"]) for b in timeline["buckets"]] == [
        ("2026-11-28T13:00:00Z", "suricata", 1),
        ("2026-11-28T15:00:00Z", "suricata", 2),
        ("2026-11-28T15:00:00Z", "zeek", 1),
    ]
    assert sum(b["count"] for b in short["buckets"]) == 3  # the current hour only
    assert [r.status_code for r in invalid] == [422, 422]


async def test_empty_timeline(node):
    app, _ = await node()

    async with browser(app) as client:
        assert (await client.get("/events/timeline")).json()["buckets"] == []


async def test_alert_counts_per_severity(node):
    _, database = await node()
    alerts = AlertRepository(database)
    for n, severity in enumerate(["high", "critical", "high", "low"]):
        await alerts.add(make_alert(alert_id=f"{n}" * 64, severity=severity))

    assert await alerts.count_by_severity() == {"critical": 1, "high": 2, "low": 1}
