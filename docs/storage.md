# Local storage

Each fog node keeps its **own** SQLite database (`DATABASE_PATH`). There is no
shared or central database. The file records the node that created it
(`meta.node_id`), and opening it with another node's `NODE_ID` fails with
`DatabaseNodeMismatch`, so data from different nodes is never mixed by
accident.

## Tables

| Table | Holds | Key | Indexed for |
|---|---|---|---|
| `events` | normalised events observed by this node | `event_id` (content hash) | time; source IP + time; event type + time |
| `alerts` | alerts raised by this node's detector | `alert_id` | detection time; source IP; rule |
| `peer_alerts` | alerts received from peers, plus `received_from` and `received_at` | `alert_id` | reception time; origin node; source IP |
| `vote_rounds` | every voting round this node knows of, and its result once closed | `round_id`; unique `(alert_id, round_number)` | state + deadline |
| `votes` | one vote per node and round (ours and peers') | `vote_id` (content hash); unique `(round_id, voter_node_id)` | alert |
| `vote_conflicts` | evidence of a node voting twice differently in a round | `(round_id, voter_node_id)` | — |
| `meta` | owner node | `key` | — |

Own and peer alerts live in separate tables, so nothing a peer sends can
overwrite or pass for one of this node's alerts. `CHECK` constraints repeat
the most important model rules in the database itself: port ranges, known
severities, confidence in [0, 1], and no alert stored as
`collaboratively_confirmed_threat`.

## Duplicates and conflicts

The first stored version always wins.

| Operation | Outcome |
|---|---|
| event with a known `event_id` | not stored; reported as a duplicate |
| own alert with a known `alert_id` | `DUPLICATE` (a replay after restart re-raises the same alert) |
| peer alert, identical re-delivery | `DUPLICATE` |
| peer alert, same `alert_id`, different content | `CONFLICT`: refused and logged (`storage.peer_alert_conflict`) |
| round announcement, identical | `DUPLICATE` |
| round announcement, other deadline or initiator | `UPDATED` if it closes earlier (deterministic merge), else `KEPT`; a closed round never changes |
| round announcement naming another origin | `CONFLICT`: refused and logged (`storage.round_conflict`) |
| vote with a known `vote_id` | `DUPLICATE` |
| second, different vote by the same node in the same round | `CONFLICT`: refused, logged (`storage.vote_conflict`), the first one kept in `vote_conflicts` |
| vote for a closed round, or cast after its deadline | `LATE`: refused |

Votes may arrive before their round and before the alert they refer to;
they are kept (no foreign keys). The voting rules are in
[voting_protocol.md](voting_protocol.md); storage applies each of them in one transaction.
Closing a round reads its votes and stores the result in the same
transaction, so no vote can slip in between.

## Transactions and concurrency

- All writes go through `Database.transaction()`: an `asyncio.Lock` plus
  `BEGIN IMMEDIATE` … `COMMIT`. Concurrent coroutines never share a
  transaction, and any exception, including task cancellation, rolls the
  whole transaction back.
- Batch inserts (`EventRepository.add_many`, `AlertRepository.add_many`) are
  atomic: either all new rows are stored or none.
- Reads use a separate read-only connection. In WAL mode they never block
  writes and only ever see committed data.
- `busy_timeout` (5 s) lets another process open the same file (for
  inspection, for example) without "database is locked" errors.
- `aiosqlite` runs each connection in its own thread, so disk I/O never
  blocks the event loop.

## Other properties

- **UTC timestamps** are stored as fixed-width text, `2026-11-28T14:05:00.000000Z`,
  which sorts chronologically and reads clearly in any SQLite client.
- **Private file**: the database is created with mode `0600` (it holds
  security data).
- **Integrity**: rows are re-validated against the Pydantic models when
  read; a tampered or corrupted row raises `CorruptRecordError` instead of
  being returned. `Database.quick_check()` runs SQLite's integrity check.
- **Schema version** is stored in `PRAGMA user_version` (currently 2). A
  database written by a newer agent version is refused rather than misread.
  An older one is upgraded in place when opened: version 1 had a revisable
  vote per node and alert without rounds; its `votes` table is kept, renamed
  `votes_v1`, and the voting tables are created.
- **Retention**: `EventRepository.delete_older_than(cutoff)` deletes old events.
  Nothing calls it automatically yet; Suricata `flow` events in particular
  make the table grow quickly.
- **Durability**: `synchronous=NORMAL` with WAL. A power cut may lose the
  last few transactions but cannot corrupt the file. The collectors re-read
  the lost events (at-least-once) and duplicates are dropped by their
  identifiers.
- **Compatibility**: needs SQLite 3.24 or newer (checked at startup). No
  newer SQL features (`STRICT`, `RETURNING`) are used, so older distributions
  on other nodes still work.
