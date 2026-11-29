/** Fog nodes, their health and status, as the node API reports them (GET /health, /nodes, /status). */

import {
  array,
  boolean,
  counts,
  date,
  integer,
  number,
  object,
  oneOf,
  optionalDate,
  optionalString,
  string,
} from './validation';

/** A fog node the dashboard monitors (configuration, not an API answer). */
export interface NodeConfig {
  id: string;
  host: string;
  port: number;
  baseUrl: string;
}

export const PEER_STATUSES = ['online', 'offline', 'unknown'] as const;
export type PeerStatus = (typeof PEER_STATUSES)[number];

/** One entry of GET /nodes: the node itself, or how it sees one of its peers. */
export interface NodeInfo {
  nodeId: string;
  address: string;
  port: number;
  isSelf: boolean;
  status: PeerStatus;
  nodeName: string | null;
  lastSeen: Date | null;
  lastError: string | null;
}

/** GET /health. */
export interface HealthReport {
  nodeId: string;
  nodeName: string;
  status: 'ok' | 'degraded';
  version: string;
  startedAt: Date;
  checkedAt: Date;
  uptimeSeconds: number;
  database: 'ok' | 'unavailable';
  peersOnline: number;
  peersTotal: number;
  outbox: Record<string, number>;
  problems: string[];
}

export const COMPONENT_STATES = ['running', 'restarting', 'stopped', 'disabled'] as const;
export type ComponentState = (typeof COMPONENT_STATES)[number];

export interface ComponentStatus {
  name: string;
  state: ComponentState;
  restarts: number;
  lastError: string | null;
}

/** GET /status (only on nodes run by the full FogShield agent). */
export interface StatusReport {
  nodeId: string;
  nodeName: string;
  version: string;
  startedAt: Date;
  checkedAt: Date;
  uptimeSeconds: number;
  components: ComponentStatus[];
  collectors: Record<string, Record<string, number>>;
  pipeline: Record<string, number>;
  normalizer: Record<string, number>;
  detector: Record<string, number>;
  publishQueue: number;
  peersOnline: number;
  peersTotal: number;
  outbox: Record<string, number>;
  /** Rows in the node's database: events, alerts, peer_alerts, voting_rounds, votes. */
  storage: Record<string, number>;
  alertsBySeverity: Record<string, number>;
}

export function parseNodeInfo(value: unknown, path = 'node'): NodeInfo {
  const o = object(value, path);
  return {
    nodeId: string(o['node_id'], `${path}.node_id`),
    address: string(o['address'], `${path}.address`),
    port: integer(o['port'], `${path}.port`),
    isSelf: boolean(o['is_self'], `${path}.is_self`),
    status: o['status'] === undefined ? 'unknown' : oneOf(o['status'], PEER_STATUSES, `${path}.status`),
    nodeName: optionalString(o['node_name'], `${path}.node_name`),
    lastSeen: optionalDate(o['last_seen'], `${path}.last_seen`),
    lastError: optionalString(o['last_error'], `${path}.last_error`),
  };
}

export function parseNodeList(value: unknown): NodeInfo[] {
  return array(value, 'nodes', parseNodeInfo);
}

export function parseHealthReport(value: unknown): HealthReport {
  const o = object(value, 'health');
  return {
    nodeId: string(o['node_id'], 'health.node_id'),
    nodeName: string(o['node_name'], 'health.node_name'),
    status: oneOf(o['status'], ['ok', 'degraded'] as const, 'health.status'),
    version: string(o['version'], 'health.version'),
    startedAt: date(o['started_at'], 'health.started_at'),
    checkedAt: date(o['checked_at'], 'health.checked_at'),
    uptimeSeconds: number(o['uptime_seconds'], 'health.uptime_seconds'),
    database: oneOf(o['database'], ['ok', 'unavailable'] as const, 'health.database'),
    peersOnline: integer(o['peers_online'], 'health.peers_online'),
    peersTotal: integer(o['peers_total'], 'health.peers_total'),
    outbox: counts(o['outbox'], 'health.outbox'),
    problems: o['problems'] === undefined ? [] : array(o['problems'], 'health.problems', string),
  };
}

function parseComponent(value: unknown, path: string): ComponentStatus {
  const o = object(value, path);
  return {
    name: string(o['name'], `${path}.name`),
    state: oneOf(o['state'], COMPONENT_STATES, `${path}.state`),
    restarts: o['restarts'] === undefined ? 0 : integer(o['restarts'], `${path}.restarts`),
    lastError: optionalString(o['last_error'], `${path}.last_error`),
  };
}

export function parseStatusReport(value: unknown): StatusReport {
  const o = object(value, 'status');
  const collectors: Record<string, Record<string, number>> = {};
  for (const [name, entry] of Object.entries(object(o['collectors'], 'status.collectors'))) {
    collectors[name] = counts(entry, `status.collectors.${name}`);
  }
  return {
    nodeId: string(o['node_id'], 'status.node_id'),
    nodeName: string(o['node_name'], 'status.node_name'),
    version: string(o['version'], 'status.version'),
    startedAt: date(o['started_at'], 'status.started_at'),
    checkedAt: date(o['checked_at'], 'status.checked_at'),
    uptimeSeconds: number(o['uptime_seconds'], 'status.uptime_seconds'),
    components: array(o['components'], 'status.components', parseComponent),
    collectors,
    pipeline: counts(o['pipeline'], 'status.pipeline'),
    normalizer: counts(o['normalizer'], 'status.normalizer'),
    detector: counts(o['detector'], 'status.detector'),
    publishQueue: integer(o['publish_queue'], 'status.publish_queue'),
    peersOnline: integer(o['peers_online'], 'status.peers_online'),
    peersTotal: integer(o['peers_total'], 'status.peers_total'),
    outbox: counts(o['outbox'], 'status.outbox'),
    storage: counts(o['storage'], 'status.storage'),
    alertsBySeverity: counts(o['alerts_by_severity'], 'status.alerts_by_severity'),
  };
}

/** The state of a collector reported by GET /status, or null when the node does not report it. */
export function collectorState(status: StatusReport | null, collector: 'suricata' | 'zeek'): ComponentStatus | null {
  return status?.components.find((c) => c.name === `collector:${collector}`) ?? null;
}
