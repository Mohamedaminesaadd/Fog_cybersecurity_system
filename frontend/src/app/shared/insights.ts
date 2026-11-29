/**
 * Pure view models for the redesigned pages, computed only from what the nodes
 * report (GET /health, /nodes, /status, /alerts). Like core/services/derive.ts,
 * nothing here estimates or decides: a value a node does not report stays null.
 */

import { collectorState } from '../core/models/node.model';
import { alertRows } from '../core/services/derive';
import { NodeState, isOnline } from '../core/services/monitoring.service';

// --- Node cards -------------------------------------------------------------------------

export interface NodeCard {
  state: NodeState;
  online: boolean;
  checked: boolean;
  name: string | null;
  suricata: string | null;
  zeek: string | null;
  events: number | null;
  alerts: number | null;
  peers: { nodeId: string; status: string; lastSeen: Date | null }[];
  problems: string[];
  version: string | null;
  nodeStatus: 'ok' | 'degraded' | null;
  uptimeSeconds: number | null;
  latencyMs: number | null;
  peersOnline: number | null;
  peersTotal: number | null;
}

export function nodeCard(state: NodeState): NodeCard {
  const online = isOnline(state);
  const health = online ? state.health!.data! : null;
  const status = online && state.status?.ok ? state.status.data! : null;
  return {
    state,
    online,
    checked: state.health !== null,
    name: health?.nodeName ?? null,
    suricata: status ? collectorState(status, 'suricata')?.state ?? null : null,
    zeek: status ? collectorState(status, 'zeek')?.state ?? null : null,
    events: status?.storage['events'] ?? null,
    alerts: status?.storage['alerts'] ?? null,
    peers: online && state.peers?.ok
      ? state.peers.data!.filter((p) => !p.isSelf).map((p) => ({ nodeId: p.nodeId, status: p.status, lastSeen: p.lastSeen }))
      : [],
    problems: health?.problems ?? [],
    version: health?.version ?? null,
    nodeStatus: health?.status ?? null,
    uptimeSeconds: health?.uptimeSeconds ?? null,
    latencyMs: online ? state.health!.latencyMs : null,
    peersOnline: health?.peersOnline ?? null,
    peersTotal: health?.peersTotal ?? null,
  };
}

// --- Peer connectivity --------------------------------------------------------------------

/** Peer connectivity as each node reports it: matrix[from][to] = status, or null when unknown. */
export function connectivityMatrix(states: NodeState[]): { ids: string[]; cells: Record<string, Record<string, string | null>> } {
  const ids = states.map((s) => s.node.id);
  const cells: Record<string, Record<string, string | null>> = {};
  for (const state of states) {
    const row: Record<string, string | null> = {};
    const view = isOnline(state) && state.peers?.ok ? state.peers.data! : null;
    for (const id of ids) {
      if (id === state.node.id) { row[id] = 'self'; continue; }
      row[id] = view?.find((p) => p.nodeId === id)?.status ?? null;
    }
    cells[state.node.id] = row;
  }
  return { ids, cells };
}

export type LinkState = 'up' | 'partial' | 'down' | 'unknown';

/** A link between two nodes, from both ends' reports: up when each sees the other online. */
export function linkState(a: string | null, b: string | null): LinkState {
  if (a === 'online' && b === 'online') return 'up';
  if (a === 'online' || b === 'online') return 'partial';
  if (a === 'offline' || b === 'offline') return 'down';
  return 'unknown';
}

// --- Cluster summary (Overview hero) --------------------------------------------------------

export type ClusterState = 'checking' | 'operational' | 'degraded' | 'down';

export interface ClusterSummary {
  state: ClusterState;
  headline: string;
  detail: string;
  total: number;
  online: number;
  /** Nodes whose collector reports "running", out of the configured nodes. */
  suricataRunning: number;
  zeekRunning: number;
  /** Peer links as the online nodes report them (GET /health); null when no node answered. */
  peerLinks: { up: number; total: number } | null;
  /** Newest alert among the alerts the nodes returned. */
  lastAlert: Date | null;
}

export function clusterSummary(states: NodeState[]): ClusterSummary {
  const online = states.filter(isOnline);
  const offline = states.filter((s) => s.health !== null && !isOnline(s)).map((s) => s.node.id);
  const degraded = online.filter((s) => s.health!.data!.status === 'degraded' || s.health!.data!.problems.length)
    .map((s) => s.node.id);
  const running = (name: 'suricata' | 'zeek') => online.filter((s) =>
    s.status?.ok && collectorState(s.status.data!, name)?.state === 'running').length;
  const peerLinks = online.length
    ? online.reduce((acc, s) => ({ up: acc.up + s.health!.data!.peersOnline, total: acc.total + s.health!.data!.peersTotal }),
      { up: 0, total: 0 })
    : null;
  const lastAlert = alertRows(states)[0]?.alert.createdAt ?? null;

  let state: ClusterState;
  let headline: string;
  const details: string[] = [];
  if (states.length && states.every((s) => s.health === null)) {
    state = 'checking';
    headline = 'Contacting the fog nodes';
  } else if (!online.length) {
    state = 'down';
    headline = 'No fog node reachable';
    details.push('None of the configured nodes answered GET /health from this browser.');
  } else if (online.length < states.length || degraded.length) {
    state = 'degraded';
    headline = 'Cluster degraded';
    const pending = states.filter((s) => s.health === null).map((s) => s.node.id);
    if (offline.length) details.push(`${offline.join(', ')} not answering`);
    if (pending.length) details.push(`${pending.join(', ')} not checked yet`);
    if (degraded.length) details.push(`${degraded.join(', ')} reporting problems`);
  } else {
    state = 'operational';
    headline = 'All fog nodes operational';
    details.push('Every node answers and reports no problem.');
  }
  return {
    state, headline, detail: details.join(' · '), total: states.length, online: online.length,
    suricataRunning: running('suricata'), zeekRunning: running('zeek'), peerLinks, lastAlert,
  };
}
