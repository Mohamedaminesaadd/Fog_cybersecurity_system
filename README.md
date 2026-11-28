# FogShield

FogShield is a decentralised, collaborative security monitoring agent for fog
nodes. Each node independently collects Suricata and Zeek events, normalises
and stores them locally, runs rule-based detection, and shares the resulting
alerts with its peers over the WireGuard network. Peers vote on each other's
alerts. **There is no central detection or decision server.** Every node keeps
working on its own when its peers are unreachable.

> The detection rules are simple heuristics for an initial prototype, not a
> complete IDS. The voting protocol is not Byzantine fault tolerant. Its
> limitations will be documented with the voting module.

## Status

| Milestone | Scope | State |
|---|---|---|
| 1 | Project structure, configuration, Pydantic models, tests | done |
| 2 | Suricata and Zeek collectors (incremental, rotation-safe, read-only) | planned |
| 3 | Event normalisation | planned |
| 4 | Local rule-based detection | planned |
| 5 | SQLite storage | planned |
| 6 | Inter-node FastAPI service and peer client | planned |
| 7 | Collaborative voting | planned |
| 8 | Entry point, structured logging, systemd template, deployment docs | planned |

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
  collectors/            Suricata / Zeek readers           (milestone 2)
  normalization/         raw record -> SecurityEvent       (milestone 3)
  detection/             local rules                       (milestone 4)
  storage/               SQLite persistence                (milestone 5)
  communication/         FastAPI app and peer client       (milestone 6)
  voting/                collaborative voting              (milestone 7)
configs/                 per-node example env files
tests/                   unit tests (synthetic data only)
docs/  deployment/  scripts/
```

## Development setup

Requires Python 3.12+.

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest
```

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

Startup fails with a clear error if the configuration is unsafe:

- `NODE_IP` may not be a wildcard (`0.0.0.0`, `::`), multicast or public address.
- Peer addresses may not be public, because inter-node traffic is plain HTTP
  inside WireGuard until mTLS is added.
- `PEER_NODES` may not list this node, repeat a node ID, or repeat an endpoint.

Loopback addresses are allowed so several nodes can run on one machine for
development.
