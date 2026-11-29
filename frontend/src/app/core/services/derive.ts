/**
 * Pure functions turning node answers into what the pages show. Nothing here
 * estimates or decides: totals add up what the reachable nodes report, and
 * collaborative results are each node's own (the dashboard only displays them).
 */

import { Alert, SEVERITIES, Severity } from '../models/alert.model';
import { EventSource } from '../models/event.model';
import { collectorState } from '../models/node.model';
import { OUTCOMES, Outcome, ROUND_STATUSES, RoundResult, RoundStatus, isClosed } from '../models/vote.model';
import { NodeState, isOnline } from './monitoring.service';

// --- Overview -------------------------------------------------------------------------

export interface OverviewMetrics {
  configuredNodes: number;
  onlineNodes: string[];
  offlineNodes: string[];
  /** Nodes whose database counters are included in the totals, and those that are not. */
  reportingNodes: string[];
  notReporting: string[];
  /** ``null``: no node reported it (shown as N/A, never as 0). */
  events: number | null;
  alerts: number | null;
  peerAlerts: number | null;
  criticalAlerts: number | null;
  rounds: number;
  roundStatuses: Record<RoundStatus, number>;
  finalOutcomes: Record<Outcome, number>;
}

function sum(values: (number | undefined)[]): number | null {
  const present = values.filter((v): v is number => typeof v === 'number');
  return present.length ? present.reduce((a, b) => a + b, 0) : null;
}

export function overviewMetrics(states: NodeState[]): OverviewMetrics {
  const online = states.filter(isOnline);
  const reporting = online.filter((s) => s.status?.ok && Object.keys(s.status.data!.storage).length > 0);
  const storage = reporting.map((s) => s.status!.data!.storage);
  const rounds = distinctRounds(states);
  const roundStatuses = Object.fromEntries(ROUND_STATUSES.map((s) => [s, 0])) as Record<RoundStatus, number>;
  const finalOutcomes = Object.fromEntries(OUTCOMES.map((o) => [o, 0])) as Record<Outcome, number>;
  for (const round of rounds) {
    roundStatuses[round.status] += 1;
    if (round.status === 'final' && round.outcome) finalOutcomes[round.outcome] += 1;
  }
  return {
    configuredNodes: states.length,
    onlineNodes: online.map((s) => s.node.id),
    offlineNodes: states.filter((s) => !isOnline(s)).map((s) => s.node.id),
    reportingNodes: reporting.map((s) => s.node.id),
    notReporting: states.filter((s) => !reporting.includes(s)).map((s) => s.node.id),
    events: sum(storage.map((s) => s['events'])),
    alerts: sum(storage.map((s) => s['alerts'])),
    peerAlerts: sum(storage.map((s) => s['peer_alerts'])),
    criticalAlerts: reporting.length ? sum(reporting.map((s) => s.status!.data!.alertsBySeverity['critical'] ?? 0)) : null,
    rounds: rounds.length,
    roundStatuses,
    finalOutcomes,
  };
}

/** Own alerts per severity, summed over the nodes that reported it (exact counts from their databases). */
export function severityCounts(states: NodeState[]): Record<Severity, number> | null {
  const reporting = states.filter((s) => isOnline(s) && s.status?.ok);
  if (!reporting.length) return null;
  const totals = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const state of reporting) {
    for (const [severity, count] of Object.entries(state.status!.data!.alertsBySeverity)) {
      if ((SEVERITIES as readonly string[]).includes(severity)) totals[severity as Severity] += count;
    }
  }
  return totals;
}

/** One result per round: the origin node's own view when available, else the first node that reported it. */
export function distinctRounds(states: NodeState[]): RoundResult[] {
  const chosen = new Map<string, RoundResult>();
  for (const state of states.filter(isOnline)) {
    for (const result of state.rounds?.data ?? []) {
      const current = chosen.get(result.roundId);
      const isOriginView = result.computedBy === result.originNodeId;
      if (!current || (isOriginView && current.computedBy !== current.originNodeId)) chosen.set(result.roundId, result);
    }
  }
  return [...chosen.values()];
}

export interface TimelineSeries {
  labels: string[];
  hours: Date[];
  /** Events per hour, per node (only nodes that answered). */
  perNode: { nodeId: string; counts: number[] }[];
  perSource: Record<EventSource, number[]>;
}

export function timelineSeries(states: NodeState[], hours: number, now: Date = new Date()): TimelineSeries {
  const start = new Date(now);
  start.setUTCMinutes(0, 0, 0);
  start.setUTCHours(start.getUTCHours() - (hours - 1));
  const slots = Array.from({ length: hours }, (_, i) => new Date(start.getTime() + i * 3_600_000));
  const index = new Map(slots.map((slot, i) => [slot.getTime(), i]));
  const perSource: Record<EventSource, number[]> = { suricata: slots.map(() => 0), zeek: slots.map(() => 0) };
  const perNode: TimelineSeries['perNode'] = [];
  for (const state of states.filter((s) => isOnline(s) && s.timeline?.ok)) {
    const counts = slots.map(() => 0);
    for (const bucket of state.timeline!.data!.buckets) {
      const i = index.get(bucket.hour.getTime());
      if (i === undefined) continue;
      counts[i] += bucket.count;
      perSource[bucket.source][i] += bucket.count;
    }
    perNode.push({ nodeId: state.node.id, counts });
  }
  const labels = slots.map((slot) => `${String(slot.getUTCHours()).padStart(2, '0')}:00`);
  return { labels, hours: slots, perNode, perSource };
}

export interface NodeActivity {
  nodeId: string;
  online: boolean;
  uptimeSeconds: number | null;
  eventsStored: number | null;
  alertsRaised: number | null;
  alertsPublished: number | null;
  lastSuccess: Date | null;
}

/** What each node's pipeline did since it started (GET /status pipeline counters). */
export function nodeActivity(states: NodeState[]): NodeActivity[] {
  return states.map((state) => {
    const status = isOnline(state) && state.status?.ok ? state.status.data! : null;
    return {
      nodeId: state.node.id,
      online: isOnline(state),
      uptimeSeconds: state.health?.ok ? state.health.data!.uptimeSeconds : null,
      eventsStored: status?.pipeline['events_stored'] ?? null,
      alertsRaised: status?.pipeline['alerts_raised'] ?? null,
      alertsPublished: status?.pipeline['alerts_published'] ?? null,
      lastSuccess: state.lastSuccess,
    };
  });
}

// --- Alerts ----------------------------------------------------------------------------

export type CollaborativeKind =
  | 'confirmed' | 'rejected' | 'inconclusive' | 'voting' | 'insufficient' | 'not_voted';

export interface CollaborativeStatus {
  kind: CollaborativeKind;
  label: string;
  /** The round the status comes from, if any. */
  round: RoundResult | null;
}

/** An alert's standing as its origin node reports it (only a final, confirmed round confirms it). */
export function collaborativeStatus(rounds: RoundResult[]): CollaborativeStatus {
  const ordered = [...rounds].sort((a, b) => a.round - b.round);
  const final = ordered.find((r) => r.status === 'final');
  if (final) {
    const kind = (final.outcome ?? 'inconclusive') as CollaborativeKind;
    const label = { confirmed: 'Collaboratively confirmed', rejected: 'Rejected by peers',
                    inconclusive: 'Inconclusive' }[final.outcome ?? 'inconclusive'];
    return { kind, label, round: final };
  }
  const latest = ordered.at(-1);
  if (!latest) return { kind: 'not_voted', label: 'Not put to a vote', round: null };
  if (latest.status === 'insufficient_participation') {
    return { kind: 'insufficient', label: `Insufficient participation (round ${latest.round})`, round: latest };
  }
  const phase = latest.status === 'quorum_reached' ? 'quorum reached' : 'provisional';
  return { kind: 'voting', label: `Voting: ${phase} (round ${latest.round})`, round: latest };
}

export interface AlertRow {
  alert: Alert;
  collaborative: CollaborativeStatus;
  /** Locally detected (origin's assessment) vs collaboratively confirmed (final vote). */
  confirmed: boolean;
}

/** Each reachable node's own alerts, with the collaborative status from that node's rounds. */
export function alertRows(states: NodeState[]): AlertRow[] {
  const rows: AlertRow[] = [];
  for (const state of states.filter((s) => isOnline(s) && s.alerts?.ok)) {
    const byAlert = new Map<string, RoundResult[]>();
    for (const round of state.rounds?.data ?? []) {
      byAlert.set(round.alertId, [...(byAlert.get(round.alertId) ?? []), round]);
    }
    for (const record of state.alerts!.data!.alerts) {
      const collaborative = collaborativeStatus(byAlert.get(record.alert.alertId) ?? []);
      rows.push({ alert: record.alert, collaborative, confirmed: collaborative.kind === 'confirmed' });
    }
  }
  return rows.sort((a, b) => b.alert.createdAt.getTime() - a.alert.createdAt.getTime());
}

export interface AlertFilter {
  severities: Severity[];
  nodes: string[];
  statuses: CollaborativeKind[];
}

export function filterAlerts(rows: AlertRow[], filter: AlertFilter): AlertRow[] {
  return rows.filter((row) =>
    (!filter.severities.length || filter.severities.includes(row.alert.severity))
    && (!filter.nodes.length || filter.nodes.includes(row.alert.originNodeId))
    && (!filter.statuses.length || filter.statuses.includes(row.collaborative.kind)));
}

// --- Voting -------------------------------------------------------------------------------

export interface VotingRow {
  round: RoundResult;
  participating: string[];
  missing: string[];
  quorumReached: boolean;
  /** Set while the round is open: what the votes so far say (may still change). */
  provisionalResult: Outcome | null;
  /** Set once the round is closed: the outcome, or "no result" without enough votes. */
  finalResult: Outcome | 'no result' | null;
}

/** One row per round and per node that computed it: nodes count independently and can differ. */
export function votingRows(states: NodeState[]): VotingRow[] {
  const rows: VotingRow[] = [];
  for (const state of states.filter(isOnline)) {
    for (const round of state.rounds?.data ?? []) {
      const heard = new Set([...round.voters, ...round.excludedVoters]);
      rows.push({
        round,
        participating: round.voters,
        missing: round.eligibleVoters.filter((v) => !heard.has(v)),
        quorumReached: round.voters.length >= round.quorum,
        provisionalResult: isClosed(round.status) ? null : round.outcome,
        finalResult: round.status === 'final' ? round.outcome
          : round.status === 'insufficient_participation' ? 'no result' : null,
      });
    }
  }
  return rows.sort((a, b) => b.round.closesAt.getTime() - a.round.closesAt.getTime()
    || a.round.computedBy.localeCompare(b.round.computedBy));
}

// --- Health ----------------------------------------------------------------------------

export interface HealthRow {
  nodeId: string;
  api: 'available' | 'unavailable' | 'not checked yet';
  responseMs: number | null;
  nodeStatus: string | null;
  database: string | null;
  suricata: string | null;
  zeek: string | null;
  peersOnline: number | null;
  peersTotal: number | null;
  lastSuccess: Date | null;
  problems: string[];
  error: string | null;
}

export function healthRows(states: NodeState[]): HealthRow[] {
  return states.map((state) => {
    const health = state.health?.ok ? state.health.data! : null;
    const status = isOnline(state) && state.status?.ok ? state.status.data! : null;
    const collector = (name: 'suricata' | 'zeek') => status ? collectorState(status, name)?.state ?? null : null;
    return {
      nodeId: state.node.id,
      api: state.health === null ? 'not checked yet' : health ? 'available' : 'unavailable',
      responseMs: state.health?.ok ? state.health.latencyMs : null,
      nodeStatus: health?.status ?? null,
      database: health?.database ?? null,
      suricata: collector('suricata'),
      zeek: collector('zeek'),
      peersOnline: health?.peersOnline ?? null,
      peersTotal: health?.peersTotal ?? null,
      lastSuccess: state.lastSuccess,
      problems: health?.problems ?? [],
      error: state.health?.error ?? null,
    };
  });
}
