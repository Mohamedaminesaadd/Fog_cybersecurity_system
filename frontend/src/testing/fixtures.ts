/**
 * Synthetic API answers, in the exact JSON shape the FogShield node API returns
 * (snake_case, ISO dates). Addresses are RFC 5737 documentation ranges. No
 * production data.
 */
import { signal } from '@angular/core';
import { of } from 'rxjs';

import { parseAlertList } from '../app/core/models/alert.model';
import { parseEventTimeline } from '../app/core/models/event.model';
import { NodeConfig, parseHealthReport, parseNodeList, parseStatusReport } from '../app/core/models/node.model';
import { parseRoundList } from '../app/core/models/vote.model';
import { ApiResult } from '../app/core/services/node-api.service';
import { NodeState, REFRESH_CHOICES, emptyState, isOnline } from '../app/core/services/monitoring.service';

export const NOW = new Date('2026-11-28T15:00:00Z');
export const NODES: NodeConfig[] = [
  { id: 'FOG-01', host: '10.8.0.1', port: 8800, baseUrl: 'http://10.8.0.1:8800' },
  { id: 'FOG-02', host: '10.8.0.3', port: 8800, baseUrl: 'http://10.8.0.3:8800' },
  { id: 'FOG-03', host: '10.8.0.4', port: 8800, baseUrl: 'http://10.8.0.4:8800' },
];
export const hex = (c: string) => c.repeat(64);

export function healthJson(nodeId: string, extra: Record<string, unknown> = {}) {
  return {
    node_id: nodeId, node_name: nodeId.toLowerCase(), status: 'ok', version: '0.1.0',
    started_at: '2026-11-28T14:00:00Z', checked_at: '2026-11-28T15:00:00Z', uptime_seconds: 3600,
    database: 'ok', peers_online: 2, peers_total: 2, outbox: {}, problems: [], ...extra,
  };
}

export function statusJson(nodeId: string, extra: Record<string, unknown> = {}) {
  return {
    node_id: nodeId, node_name: nodeId.toLowerCase(), version: '0.1.0', started_at: '2026-11-28T14:00:00Z',
    checked_at: '2026-11-28T15:00:00Z', uptime_seconds: 3600,
    components: [
      { name: 'collector:suricata', state: 'running', restarts: 0, last_error: null },
      { name: 'collector:zeek', state: 'disabled', restarts: 0, last_error: null },
      { name: 'voting', state: 'running', restarts: 0, last_error: null },
    ],
    collectors: { suricata: { lines_read: 10, malformed_lines: 0, rotations: 0 } },
    pipeline: { events_stored: 9, alerts_raised: 1, alerts_published: 1 },
    normalizer: { normalized: 9, rejected: 0 }, detector: { events_processed: 9 },
    publish_queue: 0, peers_online: 2, peers_total: 2, outbox: {},
    storage: { events: 100, alerts: 2, peer_alerts: 3, voting_rounds: 1, votes: 2 },
    alerts_by_severity: { high: 1, critical: 1 },
    ...extra,
  };
}

export function nodesJson(nodeId: string, offlinePeers: string[] = []) {
  return NODES.map((n) => ({
    node_id: n.id, address: n.host, port: n.port, is_self: n.id === nodeId,
    status: offlinePeers.includes(n.id) ? 'offline' : 'online', node_name: n.id.toLowerCase(),
    last_seen: '2026-11-28T14:59:50Z', last_error: offlinePeers.includes(n.id) ? 'connection failed' : null,
  }));
}

export function alertJson(origin: string, n: number, extra: Record<string, unknown> = {}) {
  return {
    alert_id: hex(String(n)), origin_node_id: origin, rule_id: 'suricata_high_severity', category: 'ids_signature',
    severity: 'high', assessment: 'observed_suspicious_activity', confidence: 0.6,
    title: `Synthetic alert ${n}`, description: 'Synthetic test alert.',
    created_at: `2026-11-28T14:5${n}:00Z`, first_seen: '2026-11-28T14:50:00Z', last_seen: '2026-11-28T14:50:00Z',
    source_ip: '203.0.113.10', destination_ip: '10.8.0.1', destination_port: 22, protocol: 'tcp',
    event_ids: [], evidence: { hits: 1 }, ...extra,
  };
}

export function alertsJson(nodeId: string, alerts: unknown[]) {
  return { node_id: nodeId, scope: 'local', alerts: alerts.map((alert) => ({ alert })) };
}

export function roundJson(alertN: number, origin: string, computedBy: string, extra: Record<string, unknown> = {}) {
  const eligible = NODES.map((n) => n.id).filter((id) => id !== origin);
  return {
    round_id: hex(String.fromCharCode(97 + alertN)), alert_id: hex(String(alertN)), round: 1,
    origin_node_id: origin, initiator_node_id: origin, computed_by: computedBy,
    status: 'final', outcome: 'confirmed', confirm_count: 1, reject_count: 0, abstain_count: 1,
    eligible_voters: eligible, quorum: 2, voters: eligible, excluded_voters: [],
    opened_at: '2026-11-28T14:50:00Z', closes_at: '2026-11-28T14:55:00Z', closed_at: '2026-11-28T14:51:00Z',
    computed_at: '2026-11-28T14:51:00Z', ...extra,
  };
}

export function timelineJson(nodeId: string, counts: [string, string, number][]) {
  return { node_id: nodeId, since: '2026-11-27T16:00:00Z',
           buckets: counts.map(([hour, source, count]) => ({ hour, source, count })) };
}

export function eventJson(nodeId: string, n: number, extra: Record<string, unknown> = {}) {
  return {
    event_id: hex((n % 16).toString(16)).slice(0, 62) + String(n).padStart(2, '0'), node_id: nodeId,
    timestamp: new Date(NOW.getTime() - n * 60_000).toISOString(), source: 'suricata', event_type: 'suricata.alert',
    source_ip: '203.0.113.10', destination_ip: '10.8.0.1', source_port: 40000, destination_port: 22,
    protocol: 'tcp', severity: 'high', ...extra,
  };
}

export function ok<T>(data: T, latencyMs = 12): ApiResult<T> {
  return { ok: true, data, error: null, status: 200, latencyMs, fetchedAt: NOW };
}

export function failed<T>(error = 'unreachable (network error, node offline, or this origin not allowed by API_CORS_ORIGINS)'): ApiResult<T> {
  return { ok: false, data: null, error, status: null, latencyMs: null, fetchedAt: NOW };
}

/** A node that answered everything, with one alert of its own (FOG-02) and the round on it. */
export function onlineState(node: NodeConfig, options: { alerts?: unknown[]; rounds?: unknown[]; statusExtra?: Record<string, unknown> } = {}): NodeState {
  const alerts = options.alerts ?? (node.id === 'FOG-02' ? [alertJson('FOG-02', 1, { severity: 'critical' })] : []);
  const rounds = options.rounds ?? [roundJson(1, 'FOG-02', node.id)];
  return {
    ...emptyState(node),
    health: ok(parseHealthReport(healthJson(node.id))),
    peers: ok(parseNodeList(nodesJson(node.id))),
    status: ok(parseStatusReport(statusJson(node.id, options.statusExtra))),
    alerts: ok(parseAlertList(alertsJson(node.id, alerts))),
    rounds: ok(parseRoundList(rounds)),
    timeline: ok(parseEventTimeline(timelineJson(node.id, [['2026-11-28T14:00:00Z', 'suricata', 5]]))),
    lastSuccess: NOW, lastAttempt: NOW, latency: [{ at: NOW, ms: 12 }],
  };
}

export function offlineState(node: NodeConfig): NodeState {
  return { ...emptyState(node), health: failed(), lastAttempt: NOW };
}

/** Stand-in for MonitoringService in component tests: states are set by the test. */
export class MonitoringStub {
  readonly states = signal<NodeState[]>([]);
  readonly intervalSeconds = signal(15);
  readonly lastUpdate = signal<Date | null>(NOW);
  readonly running = signal(false);
  refreshed = 0;
  readonly eventCalls: unknown[] = [];
  eventAnswers: { node: NodeConfig; result: ApiResult<unknown> }[] = [];
  onlineStates() { return this.states().filter(isOnline); }
  state(id: string) { return this.states().find((s) => s.node.id === id); }
  start() { this.running.set(true); }
  stop() { this.running.set(false); }
  refresh() { this.refreshed += 1; }
  setInterval(seconds: number) { if ((REFRESH_CHOICES as readonly number[]).includes(seconds)) this.intervalSeconds.set(seconds); }
  fetchEvents(nodes: NodeConfig[], filter: unknown) {
    this.eventCalls.push({ nodes: nodes.map((n) => n.id), filter });
    return of(this.eventAnswers.filter((a) => nodes.some((n) => n.id === a.node.id)));
  }
}
