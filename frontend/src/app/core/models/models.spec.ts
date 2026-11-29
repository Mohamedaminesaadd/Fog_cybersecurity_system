import { parseAlertList } from './alert.model';
import { eventFilterParams, parseEventList, parseEventTimeline } from './event.model';
import { collectorState, parseHealthReport, parseNodeList, parseStatusReport } from './node.model';
import { parseRoundList } from './vote.model';
import { ApiValidationError } from './validation';
import {
  alertJson, alertsJson, eventJson, healthJson, nodesJson, roundJson, statusJson, timelineJson,
} from '../../../testing/fixtures';

describe('API response validation', () => {
  it('parses every endpoint the dashboard reads', () => {
    const health = parseHealthReport(healthJson('FOG-01'));
    const status = parseStatusReport(statusJson('FOG-01'));
    const nodes = parseNodeList(nodesJson('FOG-01', ['FOG-03']));
    const alerts = parseAlertList(alertsJson('FOG-02', [alertJson('FOG-02', 1)]));
    const rounds = parseRoundList([roundJson(1, 'FOG-02', 'FOG-01')]);
    const events = parseEventList({ node_id: 'FOG-01', events: [eventJson('FOG-01', 1)] });
    const timeline = parseEventTimeline(timelineJson('FOG-01', [['2026-11-28T14:00:00Z', 'zeek', 3]]));

    expect(health.peersOnline).toBe(2);
    expect(health.startedAt.toISOString()).toBe('2026-11-28T14:00:00.000Z');
    expect(status.storage['events']).toBe(100);
    expect(status.alertsBySeverity['critical']).toBe(1);
    expect(collectorState(status, 'zeek')?.state).toBe('disabled');
    expect(nodes.find((n) => n.nodeId === 'FOG-03')?.status).toBe('offline');
    expect(alerts.alerts[0].alert.assessment).toBe('observed_suspicious_activity');
    expect(rounds[0].computedBy).toBe('FOG-01');
    expect(events.events[0].source).toBe('suricata');
    expect(timeline.buckets[0]).toEqual({ hour: new Date('2026-11-28T14:00:00Z'), source: 'zeek', count: 3 });
  });

  it('accepts empty lists', () => {
    expect(parseAlertList(alertsJson('FOG-01', [])).alerts).toEqual([]);
    expect(parseRoundList([])).toEqual([]);
    expect(parseEventList({ node_id: 'FOG-01', events: [] }).events).toEqual([]);
    expect(parseEventTimeline(timelineJson('FOG-01', [])).buckets).toEqual([]);
  });

  it.each([
    ['a missing field', () => parseHealthReport({ ...healthJson('FOG-01'), node_id: undefined }), 'health.node_id'],
    ['an unknown status', () => parseHealthReport(healthJson('FOG-01', { status: 'great' })), 'health.status'],
    ['a wrong type', () => parseStatusReport(statusJson('FOG-01', { publish_queue: '3' })), 'status.publish_queue'],
    ['a bad date', () => parseHealthReport(healthJson('FOG-01', { checked_at: 'yesterday' })), 'health.checked_at'],
    ['a bad identifier', () => parseAlertList(alertsJson('FOG-02', [alertJson('FOG-02', 1, { alert_id: 'x' })])), 'alert_id'],
    ['a confidence above 1', () => parseAlertList(alertsJson('FOG-02', [alertJson('FOG-02', 1, { confidence: 2 })])), 'confidence'],
    ['an outcome without quorum', () => parseRoundList([roundJson(1, 'FOG-02', 'FOG-01', { status: 'insufficient_participation' })]), 'outcome'],
    ['not a list', () => parseRoundList({ rounds: [] }), 'rounds'],
    ['an unknown event source', () => parseEventList({ node_id: 'FOG-01', events: [eventJson('FOG-01', 1, { source: 'syslog' })] }), 'source'],
  ])('rejects %s', (_label, parse, where) => {
    expect(parse).toThrow(ApiValidationError);
    expect(parse).toThrow(where);
  });

  it('builds bounded event query parameters', () => {
    const params = eventFilterParams({
      source: 'zeek', eventType: ' zeek.conn ', protocol: 'udp', sourceIp: '192.0.2.7', destinationIp: null,
      since: new Date('2026-11-28T14:00:00Z'), until: null, limit: 5000,
    });

    expect(params).toEqual({ limit: '1000', source: 'zeek', event_type: 'zeek.conn', protocol: 'udp',
                             source_ip: '192.0.2.7', since: '2026-11-28T14:00:00.000Z' });
  });
});
