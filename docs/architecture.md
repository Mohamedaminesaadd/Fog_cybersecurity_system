# Architecture

FogShield is a decentralised, collaborative security monitoring system for
fog nodes. Each node watches its own network with Suricata and Zeek, detects
suspicious activity on its own, and asks its peers to corroborate what it
found. **There is no central server**: no node collects, decides or
coordinates for the others, and every node keeps working alone when its
peers are unreachable.

This page is the overview; each part has its own design note (linked below).

## Deployment view

```
                         WireGuard (10.8.0.0/24, encrypted, authenticated)
       ┌────────────────────────────┬──────────────────────────────┐
       │                            │                              │
┌──────┴───────────┐      ┌─────────┴────────┐          ┌──────────┴───────┐
│ FOG-01 10.8.0.1  │◄────►│ FOG-02 10.8.0.3  │◄────────►│ FOG-03 10.8.0.4  │
│ monitors eth0    │      │ monitors wlo1    │          │ monitors enp1s0  │
│                  │◄─────┼──────────────────┼─────────►│                  │
│ Suricata, Zeek   │      │ Suricata, Zeek   │          │ Suricata, Zeek   │
│ FogShield agent  │      │ FogShield agent  │          │ FogShield agent  │
│ SQLite (own)     │      │ SQLite (own)     │          │ SQLite (own)     │
└──────────────────┘      └──────────────────┘          └──────────────────┘
        full mesh: each agent's API (TCP 8800) is reachable by its peers only
```

- Every node runs the **same software** with its **own configuration**
  (`configs/fog-0X.env`). Adding FOG-04 means adding a configuration and
  listing it in every node's `PEER_NODES`.
- The agent **reads** Suricata's `eve.json` and Zeek's logs; it never
  configures or controls the sensors, WireGuard or the firewall.
- Each node keeps its **own** SQLite database. Nothing is shared except the
  alerts, voting rounds and votes the nodes send each other.

## Inside one node

```
 /var/log/suricata/eve.json ─► SuricataCollector ─┐
 /opt/zeek/logs/current/*.log ► ZeekCollector ────┤  collectors/   read-only tailing, offsets
                                                  ▼
                                          EventNormalizer      normalization/  explicit field mappings
                                                  ▼
                                       SQLite: events          storage/        one database per node
                                                  ▼
                                          LocalDetector        detection/      heuristic rules
                                                  ▼
                                       SQLite: alerts
                                                  ▼
                                          publish queue ──► PeerClient ──► peers   communication/
                                                                  ▲
 peers ──► FastAPI (NODE_IP:8800) ──► peer alerts, rounds, votes ─┤
                                                  ▼               │
                                          VotingEngine ───────────┘                voting/
```

| Package | Role | Design note |
|---|---|---|
| `fog_agent/collectors` | incremental, read-only tailing of Suricata and Zeek logs; rotation and truncation; saved offsets | [README](../README.md#collectors) |
| `fog_agent/normalization` | sensor records → `SecurityEvent`, through documented field mappings; nothing guessed | [normalization.md](normalization.md) |
| `fog_agent/detection` | four heuristic rules over sliding windows, correlation, cooldowns | [detection.md](detection.md) |
| `fog_agent/storage` | per-node SQLite: events, alerts, peer alerts, voting rounds, votes | [storage.md](storage.md) |
| `fog_agent/communication` | the node API (FastAPI) and the peer client (retries, outbox, peer status) | [communication.md](communication.md) |
| `fog_agent/voting` | voting rounds, quorum and majority, local evaluation of peers' alerts | [voting_protocol.md](voting_protocol.md) |
| `fog_agent/node.py` | one node's lifecycle: supervised tasks, pipeline, shutdown | [node.md](node.md) |
| `fog_agent/main.py` | command line, signal handling | [node.md](node.md#running) |
| `fog_agent/preflight.py` | read-only deployment checks | [deployment.md](deployment.md#4-preflight-check) |
| `frontend/` | Angular monitoring dashboard: the browser reads each node's API directly (read-only, not part of the system) | [frontend.md](frontend.md) |
| `fog_agent/dashboard` | Streamlit monitoring client, deprecated in favour of `frontend/` | [dashboard.md](dashboard.md) |
| `fog_agent/models` | Pydantic models shared by everything above | — |
| `fog_agent/config` | configuration from environment variables, with safety checks | [README](../README.md#configuration) |

## From a log line to a confirmed threat

1. Suricata writes an alert line to `eve.json` on FOG-02. The Suricata
   collector reads it (it never writes to the log) and hands over the record.
2. The normaliser turns it into a `SecurityEvent` with a content-hash
   `event_id`; the event is stored. Re-reading the same line after a restart
   yields the same identifier, so it is recognised as a duplicate.
3. The detector applies its rules to new events only and raises an `Alert`:
   *observed suspicious activity* or *locally detected threat*. Only now are
   the collector's offsets saved.
4. The alert is stored, sent to FOG-01 and FOG-03, and put to a vote: FOG-02
   announces a `VotingRound` that closes 5 minutes later.
5. FOG-01 and FOG-03 (every node except the alert's origin) compare the alert
   with their own data and each cast one `Vote`: `confirm` if they raised an
   alert of the same category on that source, or found at least two
   independent indicators of their own, one of them about the reported kind
   of activity; `reject` if the source is in their allowlist or the alert is
   a documented false positive; `abstain` otherwise (see "How a node decides
   its vote" in [voting_protocol.md](voting_protocol.md)). Each vote goes to
   every peer.
6. Each node counts the votes it holds. With a quorum and a confirming
   majority, the round is *final* and *confirmed*: the alert becomes a
   *collaboratively confirmed threat*, on each node's own account.

## Between nodes

| Message | Endpoint | Sent by |
|---|---|---|
| alert | `POST /alerts` | the alert's origin only |
| voting round | `POST /rounds` | the node that opened it |
| vote | `POST /votes` | the voter only |
| health, node list, status | `GET /health`, `/nodes`, `/status` | any node, about itself |
| alerts, rounds, event summaries | `GET /alerts`, `/rounds`, `/rounds/{id}`, `/events` | any node, about itself |

- **Identity**: a node is recognised by its WireGuard source address. WireGuard
  ties each tunnel address to a key, provided each peer's `AllowedIPs` is its
  own /32. Requests from any other address get `403` before anything reads
  them. A node can only send
  its own alerts, rounds and votes. The authentication sits behind one
  interface (`PeerAuthenticator`), so mTLS can replace it without changing
  the endpoints.
- **Exposure**: the API binds to `NODE_IP` (the WireGuard address) only;
  wildcard and public addresses are refused at startup. The systemd unit also
  limits the agent's sockets to the WireGuard network and loopback.
- **Delivery**: at least once. Timeouts, bounded retries with backoff, and a
  per-peer outbox for unreachable peers. Every message is idempotent:
  identifiers are content hashes and re-deliveries are acknowledged as
  duplicates.

## Data and identifiers

| Object | Identifier | Why |
|---|---|---|
| `SecurityEvent` | hash of node, sensor and raw record | re-read lines are duplicates |
| `Alert` | hash of origin, rule and a per-finding key | the same finding is the same alert |
| `VotingRound` | hash of alert and round number | two nodes opening the same round open one round |
| `Vote` | hash of its whole content | a re-sent vote is a duplicate; a different vote is a detectable conflict |

The first stored version of anything wins; a peer that tries to change an
alert or a vote it already sent is refused and logged.

## Concurrency and failures

One process per node, one asyncio event loop. File reading and SQLite run in
threads (`asyncio.to_thread`, `aiosqlite`), so the loop never waits on disk.
Each part of the node is a supervised task, restarted after a failure
without stopping the others ([node.md](node.md#tasks-and-supervision)).

| Failure | Effect |
|---|---|
| a peer is down or slow | local detection is unaffected; messages wait in the outbox; votes may end in *insufficient participation*, then a new round |
| network partition | each side keeps detecting; results may differ between sides |
| storage error | the batch is retried; nothing is read further until it is stored |
| the agent crashes or stops | the unfinished batch is read again; open rounds and unpublished alerts are re-sent at start |
| a sensor stops writing | the node keeps serving its API and voting; `/status` shows no new lines |

## Security model

What it protects against:

- hosts that are not configured peers (refused by source address);
- a peer impersonating another node (each message must come from its author);
- accidental exposure of the API (bound to the WireGuard address only);
- tampering with the logs by the agent (read-only access, unprivileged user,
  sandboxed service).

What it does **not** protect against:

- a **compromised peer**: it can send false alerts and dishonest votes under
  its own identity, and fill a node's disk with messages (no per-peer quotas).
  The voting protocol is **not Byzantine fault tolerant**;
- **local users of a fog node**: requests from the node's own address are
  trusted as the node (they can read its and its peers' data, and open voting
  rounds on its alerts);
- traffic analysis inside WireGuard, or a compromised WireGuard key;
- evasion of the detection rules, which are heuristics, not a complete IDS.

## Monitoring dashboard

The Angular dashboard ([frontend.md](frontend.md)) is a set of static files
served on 127.0.0.1 of a fog node. The operator's browser loads them, then
sends `GET` requests to each node's API directly, with that node's
WireGuard identity. The nodes allow this browser origin (CORS, read only),
check the `Host` header against DNS rebinding, and refuse write requests from
web pages. The dashboard holds no state of the system and takes no decision:
stopping it changes nothing, and it keeps showing the nodes that answer when
others are offline. The earlier Streamlit dashboard
([dashboard.md](dashboard.md)) works the same way from the server side and is
deprecated.

```
 browser on FOG-0X ──GET (CORS, read only)──► FOG-01, FOG-02, FOG-03 APIs
       ▲ static files from 127.0.0.1 (ng serve, or a local static server)
```

## Main design choices

| Choice | Reason |
|---|---|
| No central server | the system must keep working when any node, or the network, fails |
| SQLite per node | no shared state to coordinate; a node's data stays on the node |
| HTTP inside WireGuard | WireGuard already encrypts and authenticates; mTLS can be added later |
| Content-hash identifiers | duplicates are harmless, so delivery can be at least once |
| Origin excluded from votes | an alert's author would otherwise count twice |
| Abstain by default when a voter saw nothing | nodes watch different networks; not seeing an attack is no evidence against it |

## Limitations

- Voting is not Byzantine fault tolerant and nodes do not agree on one
  result ([voting_protocol.md](voting_protocol.md#limitations)).
- Detection rules are simple heuristics and their state is lost on restart
  ([detection.md](detection.md), [node.md](node.md#limitations)).
- No retention: the event table grows (about 0.8 KB per event).
- Inter-node traffic relies on WireGuard for encryption; there is no mTLS yet.
- Membership is static: every node's `PEER_NODES` must list the same nodes.
- The full audit, with test evidence and measurements, is in
  [audit_report.md](audit_report.md).
