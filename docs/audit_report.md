# FogShield audit report

Date: 2026-11-28. Scope: the whole repository (agent, deployment files) at
commit `d22fbcd` plus the uncommitted deployment work, and the dashboard
added during this audit.

**Verdict.** FogShield works as designed in everything that could be tested
here: synthetic logs, in-process clusters, real HTTP between loopback nodes,
and real processes stopped by signals. The audit found and fixed two voting
bugs that could leave nodes permanently disagreeing, one security weakness in
request handling, and one configuration crash. **It is not shown to be
production-ready**: it has never processed real Suricata or Zeek output on
the three nodes, never run as the `fogshield` system service, and never run
for long. Those are the next steps (see [Deployment readiness](#deployment-readiness)).

## Method

| What | How |
|---|---|
| Code review | every module of `fog_agent/`, the deployment files and the documentation |
| Unit and integration tests | the existing suite (688 tests at the start), then new tests for each finding |
| Distributed scenarios | in-process clusters of three real `FogNode`s (collectors, storage, detection, voting, API) on a fake network that can cut links, with a manual clock to pass deadlines ([tests/test_distributed.py](../tests/test_distributed.py)) |
| Security probes | requests from unknown addresses, malformed and oversized bodies, flooding by a peer, invalid configurations |
| Measurements | pipeline throughput, database growth and API latency on synthetic data |
| Negative controls | each regression test was run against the previous code and fails there |

Environment: FOG-02 (development machine), Ubuntu 24.04, Python 3.12.3,
SQLite 3.45.1, Intel i5-11400H. Not available: FOG-01 and FOG-03, root
access, and real sensor logs (the login session cannot read
`/var/log/suricata` or `/opt/zeek/logs`; see [deployment.md](deployment.md#log-permissions)).
No host configuration was changed.

## Architecture

```
          WireGuard 10.8.0.0/24 (encrypted, authenticated)
  ┌────────────────┐        ┌────────────────┐        ┌────────────────┐
  │ FOG-01         │◄──────►│ FOG-02         │◄──────►│ FOG-03         │
  │ Suricata, Zeek │        │ Suricata, Zeek │        │ Suricata, Zeek │
  │ agent + SQLite │◄───────┼────────────────┼───────►│ agent + SQLite │
  └───────▲────────┘        └───────▲────────┘        └───────▲────────┘
          │  GET only               │                         │
          └─────────────────── dashboard (Streamlit, 127.0.0.1, runs on one node) ─┘

 inside each agent:
 eve.json / Zeek logs ─► collectors ─► normaliser ─► events (SQLite) ─► detector ─► alerts (SQLite)
                                                                                     │
           peers ◄─ alert + voting round ◄─ publish queue ◄──────────────────────────┘
           peers ─► API (NODE_IP:8800) ─► peer alerts, rounds, votes ─► voting engine ─► votes ─► peers
```

Every node runs the same code; there is no central server or coordinator. The
dashboard is a read-only client (details in [architecture.md](architecture.md)).

## Findings fixed during the audit

| # | Severity | Component | Problem | How it was found | Fix and test |
|---|---|---|---|---|---|
| 1 | **High** | voting | A node holding a *final* result refused later rounds on the alert. When nodes saw a round differently (a vote delayed for one of them), the origin got *insufficient participation*, reopened, and the other nodes refused every new round: the origin could never conclude and views diverged for good. | distributed scenario with one broken link | nodes no longer open rounds on alerts they consider decided, but take part in rounds their peers open; their own standing is unchanged. `test_a_decided_node_opens_no_new_round_but_joins_a_peers_round`, `test_late_vote_is_refused_and_views_can_diverge_but_the_origin_still_concludes` |
| 2 | **Medium** | voting | The origin reopened a round after insufficient participation only when the periodic check closed it. A round closed by a late (but in-time) vote, or while opening another round, was never reopened. | intermittent failure (1 run in 25) of the partition scenario | every close path now queues the reopening. `test_a_round_closed_by_a_late_arriving_vote_is_still_reopened`; the partition scenario then passed 30 runs out of 30 |
| 3 | **Medium** (security) | API | Requests from unknown addresses were read and parsed before being refused: malformed JSON got `422` with parser details, oversized bodies `413`, unknown paths `404`. | probe | a filter refuses unknown callers with `403` for every path before the request is read. `test_unknown_callers_are_refused_before_their_request_is_read` |
| 4 | **Medium** | configuration | Peers sharing an address (or a peer using `NODE_IP`) passed validation, then the node crashed at startup with a traceback and exit code 1, which systemd would restart every 10 s. An existing test even declared such a configuration valid. | probe | refused by validation (exit code 2, no restart). `test_nodes_must_not_share_an_address` |
| 5 | Low | dashboard | The voting page crashed when there was no round (two identical empty charts). | dashboard test | unique chart keys. `test_pages_with_an_empty_history` |

## Audit by area

| Area | Status | Evidence | Limits |
|---|---|---|---|
| 1. Architecture independence | **verified** | same code on every node; any single node down gives the same behaviour whichever it is (`test_any_single_node_down_then_back[FOG-01/02/03]`); no component coordinates | membership is static configuration |
| 2. Suricata collection | **verified on synthetic logs** | incremental reading, partial lines, rename rotation and deletion of the rotated file while running (`test_log_rotation_while_running_loses_and_duplicates_nothing`), truncation, malformed lines, saved offsets, restart | never run on the nodes' real `eve.json` |
| 3. Zeek collection | **verified on synthetic logs** | TSV with header changes and JSON, rotation, header recovery after restart (34 tests) | real zeekctl rotation (archives, compression) and real logs not tested |
| 4. Normalisation | **verified** | explicit mappings, nothing guessed, invalid records rejected (91 tests) | not checked against the variety of real sensor output |
| 5. Local detection | **verified as specified** | four heuristic rules, windows, cooldowns, correlation (54 tests) | thresholds never tuned on real traffic, false-positive rate unknown; not an IDS. On a synthetic flood of 50,000 flows from 200 sources it raised 200 alerts, one per source and cooldown |
| 6. SQLite persistence | **verified** | transactions roll back on errors and cancellation, single writer, duplicates, schema migration, tampered rows detected on read, file mode 0600 (67 tests) | no retention; no automatic integrity check |
| 7. Peer-to-peer communication | **verified** | identity by source address, retries with backoff, outbox, real timeouts, three real nodes over loopback | relies on WireGuard `AllowedIPs` being a /32 per peer (not verifiable without root); outbox in memory; no mTLS |
| 8. Collaborative voting | **verified, after fixes 1 and 2** | node failures, partition, late and conflicting votes, restarts (distributed scenarios, 74 voting tests) | not Byzantine fault tolerant; nodes can reach different results (shown by a test); with three nodes one absent node blocks every confirmation |
| 9. AsyncIO lifecycle | **verified** | supervised tasks restarted after failures, graceful shutdown on SIGTERM and SIGINT in a real process, bounded shutdown with a hanging peer, no task left after shutdown | one event loop: normalisation and detection share one CPU core |
| 10. Error handling | **verified** | storage errors retried without loss, batch re-read after restart, corrupted or unwritable database (clean exit 1), invalid configuration (exit 2), busy port, unreadable logs reported | an unexpected bug in detection skips that batch (logged) |
| 11. Security boundaries | **partly verified** | see [Security](#security) | see the limitations there |
| 12. Deployment readiness | **partly verified** | install script in fresh environments (online and offline), preflight check, unit checked by `systemd-analyze`, agent tests under the unit's sandbox in a user unit | system service never started as `fogshield`; FOG-01 and FOG-03 never inspected |

## Distributed scenarios

All in [tests/test_distributed.py](../tests/test_distributed.py) unless noted; each node runs its full pipeline.

| Scenario | Observed |
|---|---|
| FOG-01 unavailable | FOG-02 and FOG-03 keep detecting and exchange alerts; rounds end in *insufficient participation* (missing: FOG-01); the origin opens round 2; when FOG-01 returns it receives the queued alert and round and votes: round 2 is *final* |
| FOG-02 unavailable | same, symmetric |
| FOG-03 unavailable | same, symmetric |
| Network partition {FOG-01} / {FOG-02, FOG-03} | both sides keep detecting; nothing crosses; rounds on both sides end insufficient; after healing, round 2 of both alerts is final and *confirmed* on all three nodes, each computing it on its own |
| Duplicate alerts | re-sent after a restart and by the outbox: stored once (and `test_rebroadcast_is_recognised_as_duplicate`) |
| Delayed messages | a vote arriving after the deadline is refused (`409`) and the closed round does not change; the two nodes held different results (one *final*, one *insufficient*), and the origin then concluded in round 2 |
| Conflicting votes | a second, different vote by a node is refused, kept as evidence, and the node is excluded from that round (`test_conflicting_votes_exclude_the_voter`) |
| Restarted nodes | the origin restarting during a round re-sends its alert and round, the round completes, nothing is duplicated; offsets resume and replays are not detected twice (`test_restart_resumes_from_saved_offsets_and_never_detects_twice`) |
| Log rotation | rename, last lines written to the old file, new file, old file then deleted: every event stored exactly once |
| Database errors | write failures retried without losing the batch; a batch not stored before shutdown is read again; corrupted or unwritable database: clean startup failure |

## Security

| Check | Finding |
|---|---|
| API binding | `NODE_IP` only; wildcard and public addresses refused by validation and again before binding. Verified on the real agent process: `ss` shows it listening on its configured address only. |
| Input validation | strict Pydantic models with unknown fields refused, bounded sizes (alert evidence 16 KiB, 50 event references, titles 200 and descriptions 2,000 characters, vote summaries 500), body limit 256 KiB including chunked bodies, bounded query limits. |
| Resource exhaustion | Unknown callers are now refused before their request is read (finding 3), and uvicorn caps concurrent connections at 100. **Authenticated peers are not limited:** a probe stored 2,000 rounds and votes for alerts that do not exist in 3.1 s (5.35 MB). A buggy or compromised peer can fill the disk. Not fixed (needs quotas or rate limits per peer, and retention). |
| Replay | From outside WireGuard, impossible (WireGuard has replay protection). Peers' replays are harmless: duplicates are acknowledged, closed rounds refuse votes, future timestamps beyond 5 minutes are refused. Past timestamps are accepted (no freshness window for alerts). |
| Duplicate messages | idempotent everywhere (content-hash identifiers), verified. |
| Peer identity | Source address, which is only sound if every node's `AllowedIPs` gives each peer exactly its own /32. Not verifiable without root; the preflight check prints the command. **Local processes are trusted as the node**: any user with a shell on a fog node can query its API and its peers' APIs as that node, and open voting rounds on its alerts. |
| Unauthorized requests | `403` for every path from unknown addresses (finding 3); a node cannot send another node's alerts, rounds or votes; a mismatching `X-FogShield-Node` header is refused. |
| SQLite integrity | votes are re-hashed and alerts re-validated when read (tampering detected); database 0600 in a 0750 directory; WAL. No integrity check at startup. |
| Sensitive information | No secrets exist. Peers can read alerts, event summaries (new `GET /events`, without raw records) and status, by design of the trust model; raw sensor records never leave a node. Error responses are generic; `/docs` is disabled. Logs contain IP addresses and up to 120 bytes of malformed lines. The dashboard listens on 127.0.0.1 without authentication: any local user of its machine can read through it. |

## Performance

Measured on FOG-02 with synthetic Suricata flow events, one node, no peers
(`time` from start to all events stored):

| Measure | Result |
|---|---|
| Pipeline throughput (read, normalise, store, detect) | 6,700 to 8,000 events/s |
| Database growth | 0.95 to 1.1 KB per event (about 8 GB per day at 100 events/s) |
| `GET /status` with 50,000 events (includes table counts) | 3.5 ms |
| `GET /alerts?limit=1000` | 16 to 18 ms |
| Rounds and votes accepted from one peer | about 650 per second |

Bottlenecks:
- normalisation and detection run on the single event loop (one core);
- one SQLite writer;
- no retention;
- the voting maintenance pass queries every open round each 5 s;
- the dashboard sends five requests per node on each refresh.

## Missing functionality

- Retention of events, peer alerts, rounds and votes.
- Quotas or rate limits per peer.
- mTLS (the HTTP layer relies on WireGuard for encryption and on addresses for identity).
- Agreement between nodes, and Byzantine fault tolerance; cross-checking of votes between nodes.
- Automatic catch-up of missed alerts after long outages (`GET /alerts` exists but nothing calls it).
- Outbox persistence across restarts (mitigated: open rounds and unvoted alerts are re-sent at start).
- Dashboard authentication (it relies on listening on 127.0.0.1 and SSH tunnels).
- Detection tuned on real traffic, and rules for more attack types.

## Deployment readiness

Blockers before a supervised pilot on the three nodes:

1. **Service account and permissions.** No `fogshield` user exists on FOG-02;
   new Zeek log files lack a default ACL there; FOG-01 and FOG-03 were never
   inspected. Follow [deployment.md](deployment.md) and run the preflight check
   as `fogshield` on each node.
2. **WireGuard identity.** Check as root on every node that each peer's
   `AllowedIPs` is its own /32 (`sudo wg show wg0 allowed-ips`): peer
   identity depends on it.
3. **Real sensor data.** Run the collectors on the real `eve.json` and Zeek
   logs and check `/status` (malformed lines, rejected records) before relying
   on the alerts.
4. **Voting policy.** With three nodes the origin does not vote and the
   quorum is 2 of 2: whenever one node is offline, no alert can be
   confirmed. Decide whether to keep that (strict) or lower
   `VOTING__QUORUM_RATIO` (accepting a single peer's confirmation).
5. **Disk.** Without retention the database grows by about 1 KB per event.
6. **Firewall.** Make sure TCP 8800 is reachable on the WireGuard interface
   only (FogShield does not change firewall rules).

## Summary

**Verified and working** (tests or measurements in this audit):

- every node running the same pipeline independently, with no coordinator;
- Suricata and Zeek collection on synthetic logs, including rotation and restarts;
- normalisation, detection, storage, duplicate handling;
- peer communication with retries, outbox and unknown callers refused;
- collaborative voting through node failures, partitions, late and conflicting votes;
- graceful shutdown on signals, supervised tasks, storage failure handling;
- the install script in fresh environments, the preflight check;
- the dashboard, against synthetic data and three real loopback nodes, with
  offline nodes.

**Implemented but not fully verified:**

- collection of the nodes' real Suricata and Zeek logs;
- the systemd unit as a system service (checked by `systemd-analyze` and
  partly in a user unit only);
- behaviour over days of operation;
- FOG-01 and FOG-03.

**Missing:** see [Missing functionality](#missing-functionality).

**Known security limitations:**

- no Byzantine fault tolerance;
- peer identity depends on WireGuard configuration;
- local users are trusted as the node;
- no per-peer quotas;
- no mTLS;
- dashboard without authentication (localhost only).

**Deployment blockers:** see [Deployment readiness](#deployment-readiness).
