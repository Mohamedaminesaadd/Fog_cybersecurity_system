# Running a node

Every fog node runs the **same program** (`python -m fog_agent.main`) with
its **own configuration** (`configs/fog-0X.env`). There is no central
orchestrator: a node only orchestrates itself (`fog_agent/node.py`,
`FogNode`) and keeps detecting on its own when its peers are offline.

## The pipeline

```
Suricata eve.json ──► SuricataCollector ─┐
                                         ├─► normalise ─► store events ─► detect ─► store alerts
Zeek *.log ─────────► ZeekCollector ─────┘                                              │
                                                                                         ▼
                                       peers ◄── alert, then a voting round ◄── publish queue
```

For each batch read by a collector:

1. records are **normalised** into `SecurityEvent`s (invalid ones are counted and logged);
2. the events are **stored** in the node's SQLite database;
3. only the events that were **new** go to **local detection** (an event re-read after a
   restart is a duplicate and is never counted twice);
4. the alerts raised are **stored**;
5. the collector's **offsets are committed**: only now is the batch considered done;
6. each new alert goes to the **publish queue**.

A separate task sends queued alerts to the peers and opens a voting round on
each (`VOTING__OPEN_ROUNDS_FOR_LOCAL_ALERTS`, on by default; when off, alerts
are only shared). Peers' alerts, rounds and votes arrive through the API, and
the node votes in its peers' rounds (see [voting_protocol.md](voting_protocol.md)).

## Tasks and supervision

| Task | Does |
|---|---|
| `collector:suricata`, `collector:zeek` | read, process and commit batches (one task per collector) |
| `publisher` | send new local alerts to the peers and put them to a vote |
| `voting` | vote in open rounds, close rounds at their deadline, reopen failed rounds |
| `peer_monitor` | probe peers' `/health`, retry queued messages |
| `api` | serve the API on `NODE_IP:API_PORT` |

Each task runs under a supervisor. A task that fails unexpectedly is logged
(`node.task_failed`, with the traceback) and restarted after 1 s, then 2,
4... up to 60 s, while the other tasks continue. Only the API is critical:
if the API server stops, the node shuts down and exits with code 1, so that
the service manager can restart it.

## Failures

| Situation | Behaviour |
|---|---|
| peers offline or slow | nothing changes locally; messages wait in the outbox ([communication.md](communication.md)); detection never waits for peers |
| storage write fails (disk full, locked database) | the same batch is retried after 0.5 s, then 1, 2... up to 30 s; nothing further is read meanwhile; `/health` is `degraded` |
| a log file is missing or unreadable | logged (missing: INFO, "waiting for it to appear"; unreadable: ERROR); the collector keeps checking and the other collector is unaffected |
| a log line is malformed | skipped, counted, logged (first 20 at WARNING) |
| the node stops while an alert is being sent | sent again at the next start: open rounds are re-sent with their alert, and own alerts from the last hour that were never put to a vote are published (with votes enabled) |
| the publish queue (1000 alerts) is full | the alert stays stored and is published at the next start |

## Shutdown

`SIGTERM` (`systemctl stop`) and `SIGINT` (Ctrl+C) stop the node
gracefully, within `SHUTDOWN_TIMEOUT_SECONDS` (10 s):

1. collectors finish the batch in progress and commit its offsets;
2. alerts already queued get the remaining time to reach the peers;
3. the API stops accepting requests and finishes those in progress (at least 1 s);
4. background tasks are cancelled;
5. collector offsets are saved and the database is closed.

The process then exits with code 0. A batch interrupted before it was stored
is not committed, so it is read again at the next start. The node handles
these signals itself: uvicorn's own handling would re-raise `SIGTERM` after
stopping the server and kill the process before step 5.

## Health and status

| Endpoint | Shows |
|---|---|
| `GET /health` | `ok`, or `degraded` if storage is unavailable or a component is failing (`problems`); peers online; outbox sizes |
| `GET /status` | every task's state (`running`, `restarting`, `stopped`, `disabled`), restarts and last error; counters per collector (lines read, malformed, rotations...), normaliser, detector and pipeline since start (events stored and duplicate, alerts raised and published, storage failures); rows in the database (`storage`: events, alerts, peer alerts, rounds, votes); publish queue; peers |

Both answer the node itself and its peers only (`403` for anyone else).
Offline peers never make a node `degraded`: it keeps working alone.

## Configuration

All settings are in [.env.example](../.env.example). Those specific to the
running node:

| Setting | Default | Meaning |
|---|---|---|
| `SURICATA_EVE_PATH` | `/var/log/suricata/eve.json` | Suricata log (read-only) |
| `ZEEK_LOG_PATH` | `/opt/zeek/logs/current` | Zeek log directory (read-only) |
| `SURICATA_ENABLED` / `ZEEK_ENABLED` | `true` | turn a collector off, e.g. on a node without Zeek |
| `CHECKPOINT_PATH` | `/var/lib/fogshield/collector_offsets.json` | saved read offsets |
| `COLLECTOR_START_POSITION` | `end` | first run only: skip (`end`) or import (`beginning`) the existing backlog |
| `SHUTDOWN_TIMEOUT_SECONDS` | `10` | bound on a graceful shutdown |
| `VOTING__OPEN_ROUNDS_FOR_LOCAL_ALERTS` | `true` | put every new local alert to a vote |

No secret is needed or stored: peers are identified by their WireGuard
address.

## Running

```bash
.venv/bin/python -m fog_agent.main --env-file configs/fog-02.env
```

Requirements on the host (FogShield changes none of them):

- the WireGuard interface is up with `NODE_IP` assigned; otherwise the node
  exits with code 1 ("cannot listen on ...");
- the user running the agent can **read** the Suricata and Zeek logs and
  **write** the directories of `DATABASE_PATH` and `CHECKPOINT_PATH`. The
  agent is meant to run as an unprivileged `fogshield` user; an ordinary
  login user usually cannot read `/var/log/suricata` or `/opt/zeek/logs`;
- the firewall allows TCP `API_PORT` between the nodes on the WireGuard interface.

Exit codes: `0` after a requested stop, `1` if the node could not start or
had to stop, `2` if the configuration is invalid.

## Limitations

- **One process per node**, single event loop. Normalisation and detection run
  on the event loop (detection alone measured at about 13,000 events/s on the
  development machine). Higher rates would need several processes.
- **Detection state is in memory.** Sliding windows and cooldowns start empty
  after a restart, so activity spanning a restart may be detected later than
  it otherwise would.
- **Events and alerts are stored in two transactions.** If storing the alerts
  keeps failing until the node stops, the batch's events are already stored;
  when the batch is read again they are duplicates, so those alerts are not
  raised again.
- **A batch is skipped after an unexpected error** in normalisation or
  detection (a bug, not bad input, which is handled per record): the
  component restarts and continues with the next batch.
- **Retention is not scheduled.** Events grow by about 0.8 KB each;
  `EventRepository.delete_older_than` exists but nothing calls it yet.
- **No systemd unit is installed** by FogShield.
