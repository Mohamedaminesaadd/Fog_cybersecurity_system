# Event normalisation

`fog_agent.normalization.EventNormalizer` converts the `SourceRecord`s produced
by the collectors into `SecurityEvent`s. The mapping tables below are the
`SURICATA_MAPPING`, `SURICATA_ALERT_SEVERITY` and `ZEEK_MAPPINGS` constants in
[`event_normalizer.py`](../fog_agent/normalization/event_normalizer.py); tests
check that every mapped field really exists in the corresponding sensor
output.

## Rules

1. **Nothing is invented.** A value the sensor did not report (missing key,
   or Zeek's unset `-`) stays `None`. Timestamps are never replaced by the
   time of reading. Severity is set only where the sensor provides one.
2. **Strict validation.** A record with an invalid value is rejected as a
   whole, never partially mapped:
   - IP addresses must be text that parses as IPv4 or IPv6 (the number
     `12345` is refused rather than read as `0.0.48.57`);
   - ports must be integers from 0 to 65535 (`"80"`, `80.0` and `true` are refused);
   - timestamps must be ISO 8601 with a timezone, or Zeek epoch seconds
     (UTC). Naive, non-finite and out-of-range values are refused. All
     timestamps are stored in UTC.
3. **Consistent endpoints.** A port always comes from the same endpoint as
   its address. A port whose address is missing makes the record inconsistent
   and it is rejected.
4. **Raw events are preserved.** `raw_event` is the sensor record exactly as
   collected and is never modified.
5. **Deterministic identifiers.** `event_id` = SHA-256 of
   `["event", node_id, source, raw_event]` in canonical JSON (sorted keys).
   The same record read twice (after a restart, a rotation, or with keys in
   another order) gets the same identifier, so storage can drop duplicates.
   The read location (file, offset) is deliberately not part of it. Two
   byte-identical records from the same sensor on the same node therefore
   share one identifier.

Rejected records are counted (`EventNormalizer.stats`), returned with their
reason by `normalize_batch`, and logged (`event: normalizer.rejected`, the
first 20 at WARNING).

## Suricata (EVE JSON, every event type)

| SecurityEvent | EVE field | Notes |
|---|---|---|
| `timestamp` | `timestamp` | required; ISO 8601 with offset (`+0000`), converted to UTC |
| `source` | — | `suricata` |
| `event_type` | `event_type` | `suricata.<event_type>`, e.g. `suricata.alert`; must equal the collector's `log_type` |
| `source_ip` | `src_ip` | packet or flow source, as Suricata reports it |
| `source_port` | `src_port` | only with `src_ip` |
| `destination_ip` | `dest_ip` | |
| `destination_port` | `dest_port` | only with `dest_ip` |
| `protocol` | `proto` | lower-cased: `TCP` → `tcp`, `IPv6-ICMP` → `ipv6-icmp` |
| `severity` | `alert.severity` | **`alert` events only**, see below; `None` for every other type |
| `raw_event` | whole EVE object | unchanged |

`alert.severity` is Suricata's classification priority (1 = most severe):

| `alert.severity` | Severity |
|---|---|
| 1 | `high` |
| 2 | `medium` |
| 3 | `low` |
| 4 | `info` |
| anything else, or missing | `None` |

## Zeek (ASCII TSV or JSON logs)

Zeek's originator (`id.orig_*`) is the source; the responder (`id.resp_*`) is
the destination.

| SecurityEvent | conn.log | dns.log | notice.log | weird.log |
|---|---|---|---|---|
| `timestamp` | `ts` | `ts` | `ts` | `ts` |
| `event_type` | `zeek.conn` | `zeek.dns` | `zeek.notice` | `zeek.weird` |
| `source_ip` | `id.orig_h` | `id.orig_h` | `id.orig_h`, else `src` | `id.orig_h` |
| `source_port` | `id.orig_p` | `id.orig_p` | `id.orig_p` | `id.orig_p` |
| `destination_ip` | `id.resp_h` | `id.resp_h` | `id.resp_h`, else `dst` | `id.resp_h` |
| `destination_port` | `id.resp_p` | `id.resp_p` | `id.resp_p` | `id.resp_p` |
| `protocol` | `proto` | `proto` | `proto` | — (no such column) |
| `severity` | — | — | — | — |
| `raw_event` | whole row | whole row | whole row | whole row |

- `ts` is epoch seconds in UTC; microseconds are kept. ISO 8601 `ts` values
  (Zeek JSON logs with ISO timestamps) are also accepted.
- **notice.log**: when the notice belongs to a connection (`id.*` set), its
  connection tuple is used. Otherwise `src`/`dst` give the addresses, with
  no ports: Zeek's `p` field has no defined direction, so it is not mapped
  (it stays in `raw_event`). If `src`/`dst` are set and *disagree* with the
  connection tuple, the record is rejected rather than mixing two endpoints.
- Zeek logs carry no severity. Alert severity is decided later by the
  detection rules, not here.
- Other Zeek logs (`http`, `ssl`, ...) are rejected with "no mapping defined"
  until a mapping is added explicitly.
- For Zeek, `raw_event` is the row keyed by Zeek's column names with values
  converted by their declared types, i.e. what Zeek's own JSON writer would
  produce. The original TSV text is not kept.
