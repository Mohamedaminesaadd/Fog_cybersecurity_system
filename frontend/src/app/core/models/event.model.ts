/** Security events (GET /events, GET /events/timeline). Raw sensor records never leave a node. */

import { SEVERITIES, Severity } from './alert.model';
import {
  array,
  date,
  hexId,
  integer,
  object,
  oneOf,
  optionalNumber,
  optionalString,
  string,
} from './validation';

export const EVENT_SOURCES = ['suricata', 'zeek'] as const;
export type EventSource = (typeof EVENT_SOURCES)[number];

export interface SecurityEvent {
  eventId: string;
  nodeId: string;
  timestamp: Date;
  source: EventSource;
  eventType: string;
  sourceIp: string | null;
  destinationIp: string | null;
  sourcePort: number | null;
  destinationPort: number | null;
  protocol: string | null;
  severity: Severity | null;
}

export interface EventList {
  nodeId: string;
  events: SecurityEvent[];
}

export interface TimelineBucket {
  hour: Date;
  source: EventSource;
  count: number;
}

export interface EventTimeline {
  nodeId: string;
  since: Date;
  buckets: TimelineBucket[];
}

/** Filters sent to GET /events; each node applies them to its own events. */
export interface EventFilter {
  source: EventSource | null;
  eventType: string | null;
  protocol: string | null;
  sourceIp: string | null;
  destinationIp: string | null;
  since: Date | null;
  until: Date | null;
  limit: number;
}

export const MAX_EVENT_LIMIT = 1000;

export function eventFilterParams(filter: EventFilter): Record<string, string> {
  const params: Record<string, string> = {
    limit: String(Math.max(1, Math.min(Math.trunc(filter.limit) || 1, MAX_EVENT_LIMIT))),
  };
  const text: [string, string | null][] = [
    ['source', filter.source],
    ['event_type', filter.eventType],
    ['protocol', filter.protocol],
    ['source_ip', filter.sourceIp],
    ['destination_ip', filter.destinationIp],
  ];
  for (const [key, value] of text) {
    const trimmed = value?.trim();
    if (trimmed) params[key] = trimmed;
  }
  if (filter.since) params['since'] = filter.since.toISOString();
  if (filter.until) params['until'] = filter.until.toISOString();
  return params;
}

function parseEvent(value: unknown, path: string): SecurityEvent {
  const o = object(value, path);
  return {
    eventId: hexId(o['event_id'], `${path}.event_id`),
    nodeId: string(o['node_id'], `${path}.node_id`),
    timestamp: date(o['timestamp'], `${path}.timestamp`),
    source: oneOf(o['source'], EVENT_SOURCES, `${path}.source`),
    eventType: string(o['event_type'], `${path}.event_type`),
    sourceIp: optionalString(o['source_ip'], `${path}.source_ip`),
    destinationIp: optionalString(o['destination_ip'], `${path}.destination_ip`),
    sourcePort: optionalNumber(o['source_port'], `${path}.source_port`),
    destinationPort: optionalNumber(o['destination_port'], `${path}.destination_port`),
    protocol: optionalString(o['protocol'], `${path}.protocol`),
    severity: o['severity'] === undefined || o['severity'] === null
      ? null : oneOf(o['severity'], SEVERITIES, `${path}.severity`),
  };
}

export function parseEventList(value: unknown): EventList {
  const o = object(value, 'events');
  return {
    nodeId: string(o['node_id'], 'events.node_id'),
    events: array(o['events'], 'events.events', parseEvent),
  };
}

export function parseEventTimeline(value: unknown): EventTimeline {
  const o = object(value, 'timeline');
  return {
    nodeId: string(o['node_id'], 'timeline.node_id'),
    since: date(o['since'], 'timeline.since'),
    buckets: array(o['buckets'], 'timeline.buckets', (entry, path) => {
      const b = object(entry, path);
      return {
        hour: date(b['hour'], `${path}.hour`),
        source: oneOf(b['source'], EVENT_SOURCES, `${path}.source`),
        count: integer(b['count'], `${path}.count`),
      };
    }),
  };
}
