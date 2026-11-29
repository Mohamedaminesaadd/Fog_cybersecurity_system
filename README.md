# FogShield

FogShield is a decentralised, collaborative security monitoring agent for fog
nodes. Each node independently collects Suricata and Zeek events, normalises
and stores them locally, runs rule-based detection, and shares the resulting
alerts with its peers over the WireGuard network. Peers vote on each other's
alerts. **There is no central detection or decision server.** Every node keeps
working on its own when its peers are unreachable.

> The detection rules are simple heuristics for an initial prototype, not a
> complete IDS. The voting protocol is not Byzantine fault tolerant and
> nodes can reach different results; its limitations are listed in
> [docs/voting_protocol.md](docs/voting_protocol.md#limitations).

## Status

| Milestone | Scope | State |
|---|---|---|
| 1 | Project structure, configuration, Pydantic models, tests | done |
| 2 | Suricata and Zeek collectors (incremental, rotation-safe, read-only), structured logging | done |
| 3 | Event normalisation (explicit, documented field mappings) | done |
| 4 | Local rule-based detection (4 heuristic rules, correlation, cooldowns) | done |
| 5 | Local SQLite storage (events, alerts, peer alerts, votes) | done |
| 6 | Peer-to-peer API and client (retries, outbox, peer status), node runner | done |
| 7 | Collaborative voting (rounds, quorum and majority, timeouts, no coordinator) | done |
| 8 | Node orchestration: full pipeline, supervised tasks, graceful shutdown, status API | done |
| 9 | Deployment: install script, preflight check, systemd template, guides | done |
| 10 | System audit and fixes ([report](docs/audit_report.md)); Streamlit monitoring dashboard | done |
| 12 | Angular monitoring dashboard (`frontend/`), replacing Streamlit once validated on the nodes | done |

FogShield has been tested on synthetic data, in simulated clusters and between
real local processes, not yet on the nodes' real sensor logs or as a running
service on the three machines: see the
[audit report](docs/audit_report.md#deployment-readiness) before deploying.

## Nodes

| Node | WireGuard IP | Monitored interface | Config |
|---|---|---|---|
| FOG-01 | 10.8.0.1 | eth0 | [configs/fog-01.env](configs/fog-01.env) |
| FOG-02 | 10.8.0.3 | wlo1 | [configs/fog-02.env](configs/fog-02.env) |
| FOG-03 | 10.8.0.4 | enp1s0 | [configs/fog-03.env](configs/fog-03.env) |

To add FOG-04: create `configs/fog-04.env` and add `FOG-04@<ip>:8800` to the
`PEER_NODES` of every existing node. A test checks that the shipped configs form
a consistent full mesh, so extend `NODE_CONFIGS` in `tests/test_settings.py` too.

## Layout

```
fog_agent/
  config/settings.py     environment-based configuration and its safety checks
  models/                Pydantic models: events, alerts, votes, node, shared types
  logging_config.py      JSON-lines structured logging
  collectors/            base.py (tailing, offsets), Suricata EVE and Zeek TSV readers
  normalization/         SourceRecord -> SecurityEvent (mappings: docs/normalization.md)
  detection/             heuristic rules and local detector (docs/detection.md)
  storage/               per-node SQLite database and repositories (docs/storage.md)
  communication/         node API, peer client, caller identity (docs/communication.md)
  voting/                voting rounds, quorum/majority, local evaluation (docs/voting_protocol.md)
  node.py                FogNode: one node's pipeline, tasks and shutdown (docs/node.md)
  main.py                command-line entry point and signal handling
  preflight.py           read-only deployment checks (fogshield-preflight)
  dashboard/             Streamlit monitoring client, deprecated (docs/dashboard.md)
frontend/                Angular monitoring dashboard, read-only browser client (docs/frontend.md)
configs/                 per-node configurations (FOG-01, FOG-02, FOG-03)
deployment/              install.sh, fogshield.service (systemd template, never installed automatically)
scripts/                 collector_preview.py (read-only look at collected records)
tests/                   unit tests; tests/fixtures/ holds synthetic logs only
docs/                    architecture, deployment and design notes
requirements*.txt        pinned dependencies (ranges in pyproject.toml); -dashboard for the dashboard only
.streamlit/config.toml   dashboard listens on 127.0.0.1 only
```

## Documentation

| Document | Content |
|---|---|
| [docs/architecture.md](docs/architecture.md) | the system as a whole: nodes, components, data flow, security model |
| [docs/audit_report.md](docs/audit_report.md) | audit: what is verified, bugs fixed, security limitations, measurements, deployment blockers |
| [docs/frontend.md](docs/frontend.md) | the Angular monitoring dashboard: architecture, node requirements (CORS), build, deployment, tests |
| [docs/dashboard.md](docs/dashboard.md) | the Streamlit dashboard (deprecated) |
| [docs/deployment.md](docs/deployment.md) | installing and running FogShield on the three nodes, log permissions |
| [docs/voting_protocol.md](docs/voting_protocol.md) | the collaborative voting protocol and its limitations |
| [docs/node.md](docs/node.md) | one node's pipeline, failures, shutdown, health and status |
| [docs/communication.md](docs/communication.md) | the node API, peer identity, delivery to peers |
| [docs/detection.md](docs/detection.md) | detection rules, thresholds, false-positive controls |
| [docs/normalization.md](docs/normalization.md) | Suricata and Zeek field mappings |
| [docs/storage.md](docs/storage.md) | the per-node database |

## Development setup

Requires Python 3.12+.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt -e .     # pinned versions; or: pip install -e ".[dev]"
.venv/bin/python -m pytest
```

## Deployment

On each node, after the prerequisites in [docs/deployment.md](docs/deployment.md):

```bash
sudo deployment/install.sh --node FOG-02          # /opt/fogshield and /etc/fogshield only
sudo -u fogshield /opt/fogshield/venv/bin/fogshield-preflight --env-file /etc/fogshield/fogshield.env --check-peers
```

The script never creates users, changes log permissions, touches WireGuard,
Suricata, Zeek or the firewall, or installs the systemd unit: those steps
are documented for the administrator, including the read-only ACLs the
`fogshield` user needs on the Suricata and Zeek logs.

## Configuration

All settings come from environment variables; an env file (such as one of
`configs/*.env`) can supply them, with real environment variables taking
precedence. See [.env.example](.env.example).

| Variable | Required | Default | Notes |
|---|---|---|---|
| `NODE_ID` | yes | | e.g. `FOG-01`; letters, digits, `-`, `_` |
| `NODE_NAME` | yes | | human-readable name |
| `NODE_IP` | yes | | this node's WireGuard IP; the API binds here only |
| `PEER_NODES` | no | none | `FOG-02@10.8.0.3:8800,FOG-03@10.8.0.4:8800`, or a JSON list |
| `API_PORT` | no | `8800` | 1024–65535 (the agent runs unprivileged) |
| `SURICATA_EVE_PATH` | no | `/var/log/suricata/eve.json` | read-only |
| `ZEEK_LOG_PATH` | no | `/opt/zeek/logs/current` | read-only |
| `DATABASE_PATH` | no | `/var/lib/fogshield/fogshield.db` | |
| `PEER_TIMEOUT_SECONDS` | no | `3.0` | per request, max 60 |
| `LOG_LEVEL` | no | `INFO` | |
| `MONITORED_INTERFACE` | no | none | informational only; the agent never captures traffic |
| `CHECKPOINT_PATH` | no | `/var/lib/fogshield/collector_offsets.json` | saved read offsets |
| `COLLECTOR_START_POSITION` | no | `end` | first run only: `end` skips the backlog, `beginning` imports it |
| `COLLECTOR_POLL_INTERVAL` | no | `1.0` | seconds, max 60 |
| `SURICATA_EVENT_TYPES` | no | `alert,dns,flow,http,tls,anomaly` | other EVE types are skipped |
| `ZEEK_LOGS` | no | `conn,dns,notice,weird` | names inside `ZEEK_LOG_PATH` (`conn` → `conn.log`) |
| `SURICATA_ENABLED` / `ZEEK_ENABLED` | no | `true` | turn a collector off (e.g. on a node without Zeek) |
| `SHUTDOWN_TIMEOUT_SECONDS` | no | `10` | bound on a graceful shutdown |
| `DETECTION__<RULE>__<FIELD>` | no | see [docs/detection.md](docs/detection.md) | e.g. `DETECTION__REPEATED_CONNECTIONS__THRESHOLD=30` |
| `COMMUNICATION__<FIELD>` | no | see [docs/communication.md](docs/communication.md) | retries, backoff, outbox, request limits |
| `VOTING__<FIELD>` | no | see [docs/voting_protocol.md](docs/voting_protocol.md#configuration) | round timeout, quorum, majority; same values on every node |

Startup fails with a clear error if the configuration is unsafe:

- `NODE_IP` may not be a wildcard (`0.0.0.0`, `::`), multicast or public address.
- Peer addresses may not be public, because inter-node traffic is plain HTTP
  inside WireGuard until mTLS is added.
- `PEER_NODES` may not list this node, repeat a node ID, or repeat an endpoint.

Loopback addresses are allowed so several nodes can run on one machine for
development.

## Collectors

`SuricataCollector` reads `eve.json` (JSON lines) and `ZeekCollector` reads
Zeek's ASCII logs, using each file's own `#separator`, `#fields`, `#types`,
`#unset_field` and `#empty_field` metadata (no fixed column positions). Both
yield `SourceRecord`s holding the sensor's original fields; normalisation into
`SecurityEvent` happens later.

- **Read-only**: logs are opened `O_RDONLY`; nothing is ever written, truncated or deleted.
- **Bounded memory**: 64 KiB reads, at most 1000 lines per file per batch, lines over 1 MiB skipped.
- **Incomplete lines** are held until the sensor finishes writing them.
- **Rotation** (rename + new file): the old file is read to its end, then the new one from the start.
- **Truncation** (copytruncate): detected by size and by a hash of the first kilobyte; reading restarts.
- **Offsets** are saved to `CHECKPOINT_PATH` after each processed batch (atomic file replace).
  Delivery is *at-least-once*: a crash between processing and saving replays that batch,
  which storage drops as duplicates via content-hash event IDs.
- **Malformed lines** are counted, logged (first 20 at WARNING) and skipped.

Limitations: changes are detected by polling (`COLLECTOR_POLL_INTERVAL`), not
inotify. A file rotated *and compressed or moved elsewhere* while the agent is
stopped cannot be resumed, so its unread tail is lost.

## Normalisation

`EventNormalizer` maps each record to a `SecurityEvent` using explicit
per-source tables, documented in [docs/normalization.md](docs/normalization.md).
Missing values stay `None` (no IP, port, timestamp or severity is ever
guessed), invalid ones reject the whole record, and `event_id` is a content
hash so re-read records are recognised as duplicates.

## Local detection

`LocalDetector` applies four heuristic rules per source IP over sliding
event-time windows: repeated connection attempts, suspicious DNS activity,
high-severity Suricata alerts and unusual traffic patterns (scans, anomaly
bursts). Findings for the same source are correlated, cooldowns prevent
alert floods, and each alert carries severity, confidence, evidence event IDs
and its time span. See [docs/detection.md](docs/detection.md) for thresholds
and false-positive controls.

Alerts distinguish *observed suspicious activity* from a *locally detected
threat*. A *collaboratively confirmed threat* can only result from peer votes;
a node cannot claim it for its own alert. These heuristics are not a complete
IDS.

## Local storage

Each node keeps its own SQLite database at `DATABASE_PATH` (created with
mode `0600`), bound to its `NODE_ID`. It has four tables: `events`, `alerts`,
`peer_alerts` and `votes`. Writes are serialised transactions that roll back
on any error, reads use a separate connection that sees committed data only
(WAL), and the first stored version of anything wins: duplicates are dropped
and a peer that tries to change an alert it already sent is refused. See
[docs/storage.md](docs/storage.md).

## Collaborative voting

Any node can open a voting round on an alert it holds; there is no
coordinator. Every node except the alert's origin evaluates the alert
against its own data and casts one vote (`confirm`, `reject` or `abstain`)
with its evidence, and every node computes the result itself. A round needs
a quorum of votes (by default a strict majority of the eligible nodes) and
closes at its deadline (300 s) or once everyone has voted. Results are
`provisional`, `quorum_reached`, `final` or `insufficient_participation`;
only a final, confirmed result makes an alert a *collaboratively confirmed
threat*. Duplicate votes count once, a node's second, different vote in a
round is refused and excludes it, and an unreachable peer leads to
insufficient participation followed by a new round, not to a guessed
result. Rounds, votes and results are stored. See
[docs/voting_protocol.md](docs/voting_protocol.md), including its limitations.

## Monitoring dashboard

An Angular dashboard (`frontend/`) shows each node's status, events, alerts,
voting and health. The browser reads each node's API directly (`GET` only),
keeps working when some nodes are offline, and never takes part in
detection or voting. On a fog node (its WireGuard address is the browser's
identity), after adding `API_CORS_ORIGINS=http://127.0.0.1:4200` to every
node's configuration:

```bash
cd frontend && npm ci && npm start                # http://127.0.0.1:4200, localhost only
```

See [docs/frontend.md](docs/frontend.md) for the node requirements, the
production build and secure deployment. The earlier Streamlit dashboard
(`streamlit run fog_agent/dashboard/app.py`, [docs/dashboard.md](docs/dashboard.md))
is deprecated and will be removed once the Angular one is validated on the nodes.

## Running a node

Every node runs the same program with its own configuration; there is no
central orchestrator:

```bash
.venv/bin/python -m fog_agent.main --env-file configs/fog-02.env
curl http://10.8.0.3:8800/health        # from the node itself or a peer; others get 403
curl http://10.8.0.3:8800/status        # pipeline counters and task states
```

The node reads its Suricata and Zeek logs, normalises and stores the events,
runs local detection, stores its alerts, sends them to its peers and puts
them to a vote, votes in its peers' rounds, and serves its API on its
WireGuard address only. It keeps detecting when peers are offline (messages
for them wait in an outbox), retries storage failures without losing data,
restarts a failing task without stopping the others, and stops gracefully on
`SIGTERM`/`SIGINT` (offsets saved, database closed). Peers are identified by
WireGuard address: each peer's `AllowedIPs` must be its own /32. See
[docs/node.md](docs/node.md) for the pipeline, failures, shutdown and host
requirements, and [docs/communication.md](docs/communication.md) for the
security model.

To look at what the collectors produce on a node (read-only, offsets kept in memory):

```bash
sudo -u fogshield .venv/bin/python scripts/collector_preview.py --env-file configs/fog-02.env --follow
```
