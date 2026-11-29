# Local threat detection

`fog_agent.detection.LocalDetector` runs on every fog node, over that node's
own normalised events, with no dependency on peers. It applies four
heuristic rules, correlates their findings and raises structured `Alert`s.

> **This is not a complete intrusion detection system.** The rules are simple,
> explainable heuristics with fixed thresholds. They miss activity that stays
> under the thresholds, they cannot see encrypted payloads, and they will flag
> some benign behaviour. An alert is a prompt for investigation, never proof of
> an attack.

## Assessment levels

Every alert carries an `assessment` and a heuristic `confidence` in [0, 1]
(a score, not a probability).

| Level | Meaning | Who sets it |
|---|---|---|
| `observed_suspicious_activity` | A heuristic matched; plausible benign explanations exist. Confidence below 0.7. | origin node |
| `locally_detected_threat` | Strong local evidence: repeated, mostly failed, or corroborated by independent indicators. Confidence 0.7 or more. | origin node |
| `collaboratively_confirmed_threat` | Peer nodes voted to confirm it. | **only** derived from a final, confirmed voting round (`effective_assessment`, see [voting_protocol.md](voting_protocol.md)) |

An `Alert` that claims `collaboratively_confirmed_threat` itself is refused
by the model, so a single (possibly compromised) node cannot assert it.
Alert texts say "Heuristic observation, not a confirmed attack" (or "not
proof of compromise" for IDS signatures), and a test enforces that wording.

## Rules

All windows are sliding windows in **event time** (sensor timestamps),
aggregated **per source IP**. The same connection or DNS transaction
reported by both Suricata and Zeek is counted once.

| Rule | Fires when (defaults) | Severity | Base confidence |
|---|---|---|---|
| `repeated_connections` | ≥ 20 distinct connections from one source to one service (address, port, protocol) within 60 s | medium | 0.5; 0.7 if ≥ 50 % had no established session |
| `suspicious_dns` | per client within 300 s: ≥ 3 distinct suspicious names (name > 100 chars, label > 50 chars, or label ≥ 16 chars with entropy ≥ 4.0 bits/char), or ≥ 10 NXDOMAIN answers, or ≥ 30 distinct names under one parent domain | medium | 0.45, +0.15 per extra indicator (max 0.75) |
| `suricata_high_severity` | a Suricata alert with severity ≥ `high` (Suricata priority 1) | Suricata's | 0.55; 0.7 once the same signature hits 3 times in 300 s |
| `unusual_traffic` | within 60 s: ≥ 15 distinct ports on one host (vertical scan), or failed connections to ≥ 20 hosts (horizontal scan), or ≥ 20 protocol anomalies (Zeek `weird`, Suricata `anomaly`) | medium (scan) / low (anomalies only) | 0.5, +0.15 per extra indicator (max 0.8) |

"Failed" means Zeek `conn_state` in `S0 REJ RSTOS0 RSTRH SH SHR`, or a
Suricata flow with no packet back to the client.

### Built-in false-positive controls

- Connections are counted per *service*, so a client talking to many servers
  (web browsing) does not look like repeated attempts.
- Horizontal scans count only *failed* connections, for the same reason.
- Reverse-DNS names (`in-addr.arpa`, `ip6.arpa`) are never treated as suspicious.
- The entropy threshold (4.0) was calibrated so that long ordinary labels
  such as `mailserverbackup01` (3.84) are not flagged. As a consequence,
  short random labels with repeated characters can be missed.
- Zeek checksum "weirds" (`bad_TCP_checksum`, ...) are ignored: they usually
  come from NIC checksum offloading on the monitoring host itself.
- `allowlist` (CIDR networks) silences all rules for trusted sources. Activity
  from an allowlisted host that is itself compromised is then invisible.

## Correlation

When a rule fires for a source, independent indicators about the same
source within 600 s each add +0.15 confidence (max 0.95):

- alerts from *other* rules for that source;
- Zeek notices with that source (e.g. `Scan::Port_Scan`);
- Suricata alerts of any severity with that source (not for the Suricata rule
  itself, whose input is not independent evidence).

The alert lists them in `evidence.correlated_with`, and the related alert
identifiers in `evidence.related_alert_ids`. Correlation only looks at what
has already been processed: an indicator arriving after an alert raises the
confidence of the *next* alert, not of the earlier one.

## Cooldown and escalation

After an alert, the same rule stays quiet for the same source for its
`cooldown_seconds` (event time; 300 s, 600 s for DNS). Suppressed findings
are counted in `stats.alerts_suppressed`. If the evidence grows from an
observation to a local detection during the cooldown, one **escalated**
alert is raised, with `evidence.escalated_from` naming the earlier one.

## Alert contents

| Field | Content |
|---|---|
| `alert_id` | hash of node, rule, source IP, cooldown period and assessment; independent of wall-clock time, so replaying events reproduces it |
| `severity`, `assessment`, `confidence` | as above |
| `created_at` | detection time (origin node's clock) |
| `first_seen`, `last_seen` | event-time span of the evidence |
| `source_ip`, `destination_ip/port`, `protocol` | the aggregated source; the target when there is a single one |
| `event_ids` | up to 50 identifiers of the local events used as evidence |
| `evidence` | counts, thresholds, window, sample values (bounded to 16 KiB) |

## Configuration

Defaults are listed above. Any value can be overridden from the environment
with `__` as the nesting separator:

```bash
DETECTION__REPEATED_CONNECTIONS__THRESHOLD=30
DETECTION__SUSPICIOUS_DNS__ENABLED=false
DETECTION__SURICATA_ALERTS__MIN_SEVERITY=medium
DETECTION__ALLOWLIST='["192.0.2.0/24"]'
```

Invalid values (for example a zero threshold or an unknown option) stop the
agent at startup. Memory is bounded: each rule tracks at most
`max_tracked_keys` sources (least recently seen forgotten first) and each
window holds at most `max_window_entries` events, so a flood of spoofed
source addresses cannot exhaust memory.

## Limitations

- Fixed thresholds, no learned baseline: a busy legitimate service and a
  slow attacker can both be misjudged.
- Detector state is in memory. After a restart, windows start empty: activity
  that began before the restart is counted from zero.
- Events from different sensors arrive in batches, so windows are exact only
  for events processed in time order. Out-of-order events within the window
  are still counted.
- Parent domains are approximated by the last two labels (no public suffix
  list), so `example.co.uk` names all share the parent `co.uk`.
- Suricata alert direction is taken as Suricata reports it; signatures on
  response traffic can name the server as the source.
