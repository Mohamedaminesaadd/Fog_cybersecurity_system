# Collaborative voting protocol

Fog nodes vote on each other's alerts so that an alert raised by one node can
be **corroborated** by others. There is no coordinator and no fixed leader:
any node can open a vote, every node stores the votes it receives, and every
node computes the result **on its own**. FOG-01 has no special role.

> This is an initial protocol. It is **not Byzantine fault tolerant** and it
> is **not a consensus protocol**: nodes can end up with different results.
> Read the [limitations](#limitations) before relying on it.

Code: `fog_agent/voting/voting_engine.py` (rules), `fog_agent/models/votes.py`
(messages), `fog_agent/storage/vote_repository.py` (persistence).

## Messages (protocol version 1)

A **round** is one vote on one alert. It is announced with a `VotingRound`:

| Field | Meaning |
|---|---|
| `protocol_version` | `1`; any other version is refused |
| `alert_id` | the alert being voted on |
| `round` | round number on this alert, from 1 |
| `origin_node_id` | node that raised the alert |
| `initiator_node_id` | node that opened the round (any node) |
| `opened_at`, `closes_at` | the round accepts votes cast up to `closes_at` |

`round_id` is a hash of `alert_id` and `round` only. Two nodes opening the
same round at the same time therefore open one round, not two.

A **vote** is a `Vote`:

| Field | Meaning |
|---|---|
| `vote_id` | SHA-256 of all other fields; checked on reception |
| `alert_id`, `round` | the round voted in |
| `voter_node_id` | the voting node (must be the sender) |
| `decision` | `confirm`, `reject` or `abstain` (CONFIRM / REJECT / ABSTAIN) |
| `timestamp` | when the vote was cast, on the voter's clock |
| `evidence` | `summary` (text), `related_alert_ids` and `related_event_ids` (the voter's own data, at most 20 each), `observed_events` (count) |
| `protocol_version` | `1` |

Because `vote_id` covers the content, a re-delivered copy is recognisably the
same vote, and any other vote from the same node in the same round is
recognisably different.

## Who votes

The **eligible voters** of an alert are every node in this node's
configuration (itself and `PEER_NODES`) **except the alert's origin**. The
origin's opinion is the alert itself; letting it vote would count it twice.
The initiator votes if it is eligible.

| Deployment | Eligible voters per alert | Default quorum |
|---|---|---|
| 3 nodes (FOG-01 to 03) | 2 | 2 |
| 4 nodes (with FOG-04) | 3 | 2 |

## A round, step by step

1. **Open.** A node opens round *n* on an alert it holds. A running node
   does it for each new alert of its own (`VOTING__OPEN_ROUNDS_FOR_LOCAL_ALERTS`);
   an operator can also call `POST /alerts/{alert_id}/rounds` on the node itself. If it is the alert's origin it first re-sends the alert, so
   that voters have it. It then announces the round to every peer. The round
   closes `round_timeout_seconds` (300 s) later.
2. **Vote.** Every eligible node that holds the alert evaluates it against
   its **own** data, casts **one** vote, stores it, and sends it to every
   peer. A node that has not received the alert yet waits for it until the
   deadline.
3. **Count.** Each node counts the votes it holds (see below) whenever asked.
4. **Close.** The round closes at its deadline, or as soon as every eligible
   node has been heard from. The result is then stored as computed and never
   recomputed.
5. **Retry.** After *insufficient participation*, the alert's origin opens
   the next round, up to `max_rounds_per_alert` (3). A node never *opens* a
   round on an alert it holds a final result for. It still takes part in a
   round opened by a peer, whose view can differ (a vote lost or late on one
   node only): refusing would leave that peer unable to ever conclude. A
   node's own standing for the alert stays its first final result.

Rounds past their deadline are expired by the node's maintenance loop
(every `maintenance_interval_seconds`, and whenever a round or an alert
arrives).

## Quorum and majority

A vote **counts** if it belongs to the round, comes from an eligible node that
did not send conflicting votes, and was cast no later than `closes_at`.

- **Quorum**: counted votes must be *more than* `quorum_ratio` (0.5) of the
  eligible voters, i.e. `floor(ratio × eligible) + 1`, capped at all of them.
  With the default this is a strict majority of the eligible voters.
  **Abstentions count** towards the quorum: they are participation.
- **Majority**: among the *decisive* votes (confirm + reject), an outcome
  needs *more than* `majority_ratio` (0.5) of them. **Abstentions do not
  count** here.

| Counted votes | Outcome |
|---|---|
| confirm > ratio × (confirm + reject) | `confirmed` |
| reject > ratio × (confirm + reject) | `rejected` |
| tie, or only abstentions | `inconclusive` |

Example with three nodes: FOG-02 raises an alert, FOG-01 confirms (it
detected the same source itself), FOG-03 abstains (it saw nothing). Two
votes of two: quorum reached; one decisive vote, a confirmation:
**confirmed**.

## Result states

Each node's `RoundResult` has a `status`:

| Status | Round | Meaning | Outcome |
|---|---|---|---|
| `provisional` | open | fewer votes than the quorum so far | what the votes so far say; can change |
| `quorum_reached` | open | enough votes, but eligible nodes may still vote | can still change |
| `final` | closed | quorum reached when the round closed | fixed |
| `insufficient_participation` | closed | quorum not reached when the round closed | none (`null`) |

Only a **final, confirmed** result turns an alert into a
`collaboratively_confirmed_threat` (`effective_assessment`,
`VotingEngine.assessment`). Every other state leaves the origin's own
assessment (`observed_suspicious_activity` or `locally_detected_threat`)
unchanged. A result also lists `eligible_voters`, `voters` (counted),
`missing_voters` (not heard from), `excluded_voters` (conflicting votes) and
`computed_by` (the node that computed it).

## Rules for incoming messages

Round announcements (`POST /rounds`):

| Situation | Answer |
|---|---|
| new round | `201 inserted` |
| identical re-delivery | `200 duplicate` |
| same round, different deadline or initiator | merged: the one that **closes earliest** wins (ties: smaller initiator ID, then earlier opening). `200 updated` if adopted, `200 stale` if not. A closed round never changes. |
| sender is not the initiator | `403` |
| duration outside `min_round_seconds`..`max_round_seconds`, already closed, round number above the limit, unknown origin, opened in the future | `422` |
| this node holds the alert from another origin, or the round names another origin | `409` |

The merge rule does not depend on arrival order, so nodes that received the
same announcements agree on the deadline.

Votes (`POST /votes`):

| Situation | Answer |
|---|---|
| new vote | `201 inserted` (kept even if its round or alert has not arrived yet) |
| same `vote_id` again | `200 duplicate`, counted once |
| the voter already voted differently in this round | `409`; refused, the conflicting vote is kept as evidence (`vote_conflicts`), and **neither** of the voter's votes counts in this node's result |
| round closed, or vote cast after `closes_at` | `409` |
| voter is the alert's origin, not a known node, or not the sender | `403` |
| `vote_id` does not match the content, unknown fields, other protocol version | `422` |

A node never votes twice itself: its vote is stored before it is sent, and a
restarted node finds it in its database instead of casting a new one.

## Unavailable peers and timeouts

- **Requests** to peers have timeouts, bounded retries and a per-peer outbox
  ([communication.md](communication.md)). Opening a round or voting never
  blocks on a dead peer.
- **The round deadline** bounds how long a vote waits: a round never stays
  open forever, whatever happens to the peers.
- **A peer that comes back** before the deadline receives the queued alert,
  round and votes from the others' outboxes, and votes.
- **A peer that stays away** leads to `insufficient_participation`, not to a
  result made up from fewer votes than the quorum; the origin then opens a
  new round.
- **After a restart**, a node re-sends its announcements and votes for rounds
  still open (the outbox lives in memory), and closes rounds whose deadline
  passed while it was down.

## How a node decides its vote

The default `LocalEvidenceEvaluator` (`fog_agent/voting/evidence.py`)
compares the alert with the node's own data about the alert's source
address, over the alert's evidence span widened by `evidence_window_seconds`
(15 min) on each side. Both sides use event time (when the activity
happened), not detection time, so an alert detected late, e.g. while
importing a backlog, still corroborates. Events and alerts outside that
window never influence the vote.

It reads the node's own Suricata and Zeek events with the same helpers as
the detection rules ([detection.md](detection.md)), and looks for
**indicators**: kinds of suspicious observation about the source. An
indicator is **relevant** when it describes the kind of activity the alert
reports (its category); otherwise it is only **supporting**.

| Alert category | Relevant indicators (this node's own events) |
|---|---|
| `repeated_connections` | ≥ 5 failed connections from the source to the alert's service (destination port and protocol), on any local host |
| `traffic_anomaly` | ≥ 5 ports with failed connections on one local host; failed connections to ≥ 5 local hosts; ≥ 5 protocol anomalies other than the ignored checksum ones. Only the kinds the alert claims in `evidence.indicators`, when it names them |
| `suspicious_dns` | ≥ 2 query names flagged by the `suspicious_dns` name test; ≥ 5 NXDOMAIN answers; ≥ 10 names under one parent domain (reverse-DNS names excluded) |
| `ids_signature` | Suricata alerts with the alert's `evidence.signature_id`; other Suricata alerts at or above `suricata_alerts.min_severity` |
| `other` | none |

Supporting indicators, for every category: Zeek notices about the source,
Suricata alerts of at least medium severity (not for `ids_signature`, whose
own input they are), and the node's own alerts on the source of another
category. They follow the local detector's notion of independent
corroboration, but never confirm on their own: another kind of activity
does not show that the reported one happened.

Failed means Zeek `conn_state` in `S0 REJ RSTOS0 RSTRH SH SHR`, or a
Suricata flow with no packet back to the client. Connections reported by
both sensors are counted once. Event volume is **never** an indicator:
any number of ordinary connections from a source leads to `abstain`.

The checks run in this order; the first that applies decides:

| This node | Vote |
|---|---|
| the alert has no source address | `abstain` |
| the source is in its `DETECTION__ALLOWLIST` (known legitimate) | `reject` |
| the alert is a `suspicious_dns` alert whose only claim is suspicious names, every one under `DETECTION__SUSPICIOUS_DNS__IGNORED_SUFFIXES` (reverse DNS by default), with its name list complete | `reject` (known false positive) |
| it raised an alert of its own on the source, of the **same category**, overlapping the window | `confirm` (evidence: those alert IDs) |
| ≥ 2 indicator kinds, at least one of them relevant | `confirm` (evidence: the supporting event and alert IDs) |
| a single indicator, or only supporting ones | `abstain` (evidence: what was found and why it is not enough) |
| traffic from the source, but no indicator | `abstain` (evidence: event count and sample) |
| no traffic from the source | `abstain` |

Seeing benign-looking traffic, or nothing at all, is **not** treated as
evidence against an alert raised elsewhere: nodes watch different networks
and an attacker may target only one. `reject` needs a positive reason (an
allowlist entry, or a documented false-positive pattern in the alert's own
evidence). The thresholds above are `EvidenceThresholds` defaults, chosen
below the detection rules' own thresholds because an indicator only
corroborates; they are not tuned on real traffic.

Every vote's `evidence.summary` (≤ 500 characters) states the decision, the
period examined, the indicators found and why they do or do not suffice;
`related_event_ids` and `related_alert_ids` (at most 10 each by default, never
more than 20) list the node's own records behind it, taking from every
indicator in turn; `observed_events` is the number of events examined. The
evaluator is pluggable (`VoteEvaluator`).

## Persistence

Everything is kept in the node's own database ([storage.md](storage.md)):
every round it knows of (`vote_rounds`), every accepted vote (`votes`), the
result computed when each round closed (stored as JSON next to the round),
and the evidence of conflicting votes (`vote_conflicts`). Retention of voting
records is not implemented yet.

## Configuration

| Setting | Default | Meaning |
|---|---|---|
| `VOTING__ROUND_TIMEOUT_SECONDS` | `300` | how long rounds this node opens stay open |
| `VOTING__MIN_ROUND_SECONDS` / `VOTING__MAX_ROUND_SECONDS` | `30` / `86400` | round durations accepted from peers |
| `VOTING__QUORUM_RATIO` | `0.5` | quorum: counted votes > ratio × eligible voters |
| `VOTING__MAJORITY_RATIO` | `0.5` | majority: decisive votes for one side > ratio × decisive votes (0.5 to < 1) |
| `VOTING__MAX_ROUNDS_PER_ALERT` | `3` | rounds per alert |
| `VOTING__REOPEN_ON_INSUFFICIENT_PARTICIPATION` | `true` | the origin opens a new round after insufficient participation |
| `VOTING__EVIDENCE_WINDOW_SECONDS` | `900` | how far around the alert a voter looks for its own evidence |
| `VOTING__MAINTENANCE_INTERVAL_SECONDS` | `5` | how often deadlines and pending votes are checked |
| `VOTING__OPEN_ROUNDS_FOR_LOCAL_ALERTS` | `true` | the running node puts each new local alert to a vote (otherwise it only shares it) |

**All nodes should use the same values.** Each node applies its own
configuration to the results it computes.

## Trying it

A running node puts its new alerts to a vote by itself. To open a round by
hand on an alert stored on FOG-02 (from the node itself; peers get `403`),
then look at each node's result:

```bash
curl -X POST http://10.8.0.3:8800/alerts/<alert_id>/rounds
curl http://10.8.0.3:8800/rounds?alert_id=<alert_id>     # FOG-02's result
curl http://10.8.0.1:8800/rounds/<round_id>              # FOG-01's own result and votes
```


## Limitations

1. **No Byzantine fault tolerance.** A compromised or faulty node votes
   with its real identity and its vote counts. With the default rules, one
   dishonest node can make an alert *confirmed* when the other voters
   abstain (the common case when nodes watch different networks), or block
   a confirmation by rejecting it. Nothing verifies a voter's evidence.
2. **No agreement between nodes.** Each node counts the votes *it*
   received. Lost messages, or a vote arriving at one node before and at
   another after the deadline, give different results on different nodes.
   There is no step in which nodes agree on one result; `computed_by` says
   whose view a result is.
3. **Equivocation is detected locally only.** A node sending different votes
   to different peers is caught only by a node that receives both. Nodes do
   not compare the votes they received (`GET /rounds/{round_id}` exposes
   them, so a cross-check could be added).
4. **Clocks matter.** Deadlines come from the initiator's clock and vote
   timestamps from the voter's. Nodes must keep their clocks synchronised
   (NTP). Timestamps more than `max_clock_skew_seconds` in the future are
   refused, but a voter whose clock is behind can still have a late vote
   accepted by a node that has not closed the round yet.
5. **Membership comes from each node's configuration.** Eligible voters and
   the quorum depend on `PEER_NODES`. While FOG-04 is being added, nodes with
   different peer lists compute different quorums.
6. **The origin does not vote.** In the current three-node network only two
   nodes vote on each alert and the default quorum needs both: one node
   offline means no result (`insufficient_participation`). Lowering
   `VOTING__QUORUM_RATIO` accepts fewer votes, at the price of trusting a
   single peer.
7. **Heuristic evidence.** The default evaluator correlates by source IP,
   time window and category, with untuned thresholds. A node that watches
   different traffic will often `abstain`; `reject` only comes from the
   allowlist and one documented false-positive pattern (most false
   positives cannot be proven from the fields available); a spoofed source
   address can produce misleading corroboration; and indicators derived
   from the same sensor logs are not fully independent of each other.
8. **Concurrent openings** merge deterministically only between nodes that
   received all the announcements.
9. **Only the origin reopens rounds** automatically. If it is down when a
   round fails, no new round starts until a node opens one explicitly.
10. **Resource use by peers.** An authenticated peer can announce rounds and
    send votes for alerts that do not exist; they are stored. Peers are
    trusted not to flood (WireGuard authentication only), and voting
    records are not yet subject to retention.
