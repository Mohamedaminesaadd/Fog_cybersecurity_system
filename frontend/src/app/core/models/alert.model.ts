/** Security alerts (GET /alerts). An alert never claims collaborative confirmation itself. */

import {
  ApiValidationError,
  array,
  date,
  hexId,
  number,
  object,
  oneOf,
  optionalArray,
  optionalDate,
  optionalNumber,
  optionalString,
  string,
} from './validation';

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const ALERT_CATEGORIES = [
  'repeated_connections', 'suspicious_dns', 'ids_signature', 'traffic_anomaly', 'other',
] as const;
export type AlertCategory = (typeof ALERT_CATEGORIES)[number];

/** The origin node's own assessment. `collaboratively_confirmed_threat` only comes from a final vote. */
export const ASSESSMENTS = [
  'observed_suspicious_activity', 'locally_detected_threat', 'collaboratively_confirmed_threat',
] as const;
export type Assessment = (typeof ASSESSMENTS)[number];

export interface Alert {
  alertId: string;
  originNodeId: string;
  ruleId: string;
  category: AlertCategory;
  severity: Severity;
  assessment: Assessment;
  confidence: number;
  title: string;
  description: string;
  createdAt: Date;
  firstSeen: Date;
  lastSeen: Date;
  sourceIp: string | null;
  destinationIp: string | null;
  destinationPort: number | null;
  protocol: string | null;
  eventIds: string[];
  evidence: Record<string, unknown>;
}

export interface AlertRecord {
  alert: Alert;
  receivedFrom: string | null;
  receivedAt: Date | null;
}

export interface AlertList {
  nodeId: string;
  scope: 'local' | 'peer';
  alerts: AlertRecord[];
}

export function severityRank(severity: Severity | null): number {
  return severity === null ? -1 : SEVERITIES.indexOf(severity);
}

export const CATEGORY_LABELS: Record<AlertCategory, string> = {
  repeated_connections: 'Repeated connections',
  suspicious_dns: 'Suspicious DNS',
  ids_signature: 'IDS signature',
  traffic_anomaly: 'Traffic anomaly',
  other: 'Other',
};

export function parseAlert(value: unknown, path = 'alert'): Alert {
  const o = object(value, path);
  const confidence = number(o['confidence'], `${path}.confidence`);
  if (confidence < 0 || confidence > 1) throw new ApiValidationError(`${path}.confidence`, 'a number between 0 and 1');
  return {
    alertId: hexId(o['alert_id'], `${path}.alert_id`),
    originNodeId: string(o['origin_node_id'], `${path}.origin_node_id`),
    ruleId: string(o['rule_id'], `${path}.rule_id`),
    category: oneOf(o['category'], ALERT_CATEGORIES, `${path}.category`),
    severity: oneOf(o['severity'], SEVERITIES, `${path}.severity`),
    assessment: oneOf(o['assessment'], ASSESSMENTS, `${path}.assessment`),
    confidence,
    title: string(o['title'], `${path}.title`),
    description: optionalString(o['description'], `${path}.description`) ?? '',
    createdAt: date(o['created_at'], `${path}.created_at`),
    firstSeen: date(o['first_seen'], `${path}.first_seen`),
    lastSeen: date(o['last_seen'], `${path}.last_seen`),
    sourceIp: optionalString(o['source_ip'], `${path}.source_ip`),
    destinationIp: optionalString(o['destination_ip'], `${path}.destination_ip`),
    destinationPort: optionalNumber(o['destination_port'], `${path}.destination_port`),
    protocol: optionalString(o['protocol'], `${path}.protocol`),
    eventIds: optionalArray(o['event_ids'], `${path}.event_ids`, hexId),
    evidence: o['evidence'] === undefined ? {} : object(o['evidence'], `${path}.evidence`),
  };
}

export function parseAlertList(value: unknown): AlertList {
  const o = object(value, 'alerts');
  return {
    nodeId: string(o['node_id'], 'alerts.node_id'),
    scope: oneOf(o['scope'], ['local', 'peer'] as const, 'alerts.scope'),
    alerts: array(o['alerts'], 'alerts.alerts', (entry, path) => {
      const record = object(entry, path);
      return {
        alert: parseAlert(record['alert'], `${path}.alert`),
        receivedFrom: optionalString(record['received_from'], `${path}.received_from`),
        receivedAt: optionalDate(record['received_at'], `${path}.received_at`),
      };
    }),
  };
}
