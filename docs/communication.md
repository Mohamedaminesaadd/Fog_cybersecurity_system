# Peer-to-peer communication

Every fog node runs its own FastAPI application. There is no central server:
each node sends its own alerts, the voting rounds it opens and its own votes
directly to every peer listed in
`PEER_NODES`, and no peer is assumed to be online.

```
FOG-01 10.8.0.1:8800  <──►  FOG-02 10.8.0.3:8800
        ▲                          ▲
        └──────►  FOG-03 10.8.0.4:8800  ◄──┘        (HTTP inside WireGuard)
```

## Endpoints

| Endpoint | Purpose | Answers |
|---|---|---|
| `GET /health` | node, storage and peer status, failing components | `200` (`status: ok` or `degraded`) |
| `GET /status` | pipeline counters and task states ([node.md](node.md#health-and-status)) | `200` |
| `GET /nodes` | this node and every peer with status, last seen, last error | `200` |
| `POST /alerts` | a peer submits an alert **it originated** | `201` inserted, `200` duplicate, `403`, `409`, `413`, `422`, `503` |
| `GET /alerts?scope=local\|peer&since=&source_ip=&limit=` | own or received alerts, newest first | `200` |
| `GET /events?source=&event_type=&source_ip=&destination_ip=&protocol=&since=&until=&limit=` | this node's own events, newest first, **without** their raw sensor records | `200`, `422` |
| `GET /events/timeline?hours=` | this node's events per hour and sensor (exact counts, 1 to 168 hours) | `200`, `422` |
| `POST /rounds` | a peer announces a voting round **it opened** | `201` inserted, `200` duplicate/updated/stale, `403`, `409`, `422` |
| `POST /votes` | a peer submits **its own** vote in a round | `201` inserted, `200` duplicate, `403` (e.g. the alert's origin voting), `409` (second vote in the round, or round closed), `422` |
| `GET /rounds?alert_id=&limit=` | this node's own results for the rounds it knows | `200` |
| `GET /rounds/{round_id}` | this node's result for one round, the votes behind it and any conflicting votes | `200`, `404` |
| `POST /alerts/{alert_id}/rounds?timeout_seconds=` | **this node only**: open a voting round on an alert it holds | `201`, `403` from a peer, `404`, `409`, `422` |

The voting endpoints and their rules are described in [voting_protocol.md](voting_protocol.md).

Re-sending a message is always safe: duplicates are acknowledged with `200`
and not stored twice. Bodies are validated by the same Pydantic models used
everywhere else (unknown fields, invalid IPs or ports, self-confirmed alerts:
`422`). Timestamps more than 5 minutes in the future are refused, because
they point to a wrong clock on the sender. Bodies over 256 KiB get `413`
before being buffered. `/docs` and `/openapi.json` are disabled.

## Network security

- The API binds to `NODE_IP` only, the node's WireGuard address. Wildcard
  and public addresses are refused at startup (settings validation, and again
  in `server_config`).
- Outgoing requests leave from `NODE_IP` and ignore `HTTP_PROXY`-style
  variables (`trust_env=False`), so they cannot be diverted outside the tunnel.
- WireGuard itself is neither configured nor modified by FogShield.

### Who is calling? (authentication, today and later)

Every request must come from a configured peer or from the node itself.
Anything else gets `403`, for every path, before the request is read (so an
unknown caller learns nothing about the API and cannot make the node parse
its payloads). The caller is identified by its **source address**:
WireGuard binds each peer's tunnel address to its key, so a packet from
`10.8.0.3` was sent with FOG-02's key. This holds **only if each peer's
`AllowedIPs` is its own /32** on every node. On top of that:

- a node may only submit alerts whose `origin_node_id` is itself, rounds
  whose `initiator_node_id` is itself, and votes whose `voter_node_id` is itself;
- the `X-FogShield-Node` header must match the address, if present;
- `X-Forwarded-For` and other proxy headers are never trusted (`proxy_headers=False`);
- the `Host` header must be the node's own address, else `400` (protects
  against DNS rebinding through a browser);
- a write request carrying an `Origin` header (that is, sent by a web page) is
  refused with `403` (cross-site request forgery);
- browsers may read the API only from the origins listed in
  `API_CORS_ORIGINS` (CORS, `GET` only, no credentials; empty by default).
  This is for the monitoring dashboard ([frontend.md](frontend.md)) and never
  replaces caller identity.

Endpoints depend only on the `PeerAuthenticator` interface
(`communication/auth.py`). Moving to mTLS later means adding an authenticator
that maps a client certificate to a node ID, and serving HTTPS; the
endpoints stay unchanged.

**Limits:** this does not protect against a compromised peer, which can still
send false alerts and votes under its own, correct identity, and traffic is
not encrypted at the HTTP layer (WireGuard encrypts it in transit).

## Delivery to peers

`PeerClient.broadcast_alert` / `broadcast_round` / `broadcast_vote` contact all peers concurrently.

1. **Timeouts**: `PEER_TIMEOUT_SECONDS` (3 s) for each request.
2. **Retries**: up to `max_attempts` (3) for timeouts, connection errors,
   `5xx` and `429`, after a bounded exponential backoff with jitter: 0.5 s,
   1 s, ... capped at 5 s, each multiplied by a random factor in [0.5, 1].
3. **Final answers** are not retried: `201`/`200` (delivered or already
   known), `409` (the peer holds another version, or the round has closed),
   other `4xx` (rejected).
4. **Unreachable peers** are marked offline and messages for them go to a
   per-peer **outbox** (1000 messages, oldest dropped first; the same message
   queued twice is kept once). An offline peer is not contacted again until
   its retry time: 5 s, doubling after each failure, up to 5 min. Messages for
   it are queued at once, so a dead peer never slows the node down.
5. Every `health_check_interval_seconds` (15 s) the node probes its peers'
   `/health` (checking that each answers with the expected node ID) and
   flushes the outbox to peers that are back.

Status changes are logged once (`peer.offline`, `peer.online`), not on every
attempt. The outbox lives in memory: it covers peer outages, not agent
restarts. `PeerClient.fetch_alerts` (`GET /alerts`) lets a node catch up from
a peer.

## Configuration

| Setting | Default |
|---|---|
| `PEER_NODES` | `FOG-02@10.8.0.3:8800,...` |
| `PEER_TIMEOUT_SECONDS` | `3.0` |
| `COMMUNICATION__MAX_ATTEMPTS` | `3` |
| `COMMUNICATION__BACKOFF_INITIAL_SECONDS` / `..._MAX_SECONDS` | `0.5` / `5.0` |
| `COMMUNICATION__OFFLINE_RETRY_INITIAL_SECONDS` / `..._MAX_SECONDS` | `5` / `300` |
| `COMMUNICATION__HEALTH_CHECK_INTERVAL_SECONDS` | `15` |
| `COMMUNICATION__OUTBOX_SIZE` | `1000` (0 disables) |
| `COMMUNICATION__MAX_CLOCK_SKEW_SECONDS` | `300` |
| `COMMUNICATION__MAX_REQUEST_BYTES` | `262144` |

## Running a node

```bash
.venv/bin/python -m fog_agent.main --env-file configs/fog-02.env
```

Requirements on the host (FogShield does not change any of them):

- the WireGuard interface is up and `NODE_IP` is assigned to it;
- `DATABASE_PATH`'s directory is writable by the user running the agent.
  For a quick trial as an ordinary user, override it, for example
  `DATABASE_PATH=./data/fog-02.db`;
- the host firewall allows TCP `API_PORT` between the nodes on the WireGuard interface.

Then, from the node itself or from a peer:

```bash
curl http://10.8.0.3:8800/health
curl http://10.8.0.3:8800/nodes
```

From any other address the API answers `403`. The full node (collection,
detection, publication, voting, API) is described in [node.md](node.md).
