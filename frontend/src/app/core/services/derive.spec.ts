import {
  alertRows, collaborativeStatus, distinctRounds, filterAlerts, healthRows, overviewMetrics, severityCounts,
  timelineSeries, votingRows,
} from './derive';
import { NodeState } from './monitoring.service';
import { parseRoundList } from '../models/vote.model';
import { emptyState } from './monitoring.service';
import { NODES, NOW, alertJson, offlineState, onlineState, roundJson } from '../../../testing/fixtures';

const all = (): NodeState[] => NODES.map((n) => onlineState(n));

describe('derived views', () => {
  it('totals only what reachable nodes report, and names the others', () => {
    const states = [offlineState(NODES[0]), onlineState(NODES[1]), onlineState(NODES[2])];
    const m = overviewMetrics(states);

    expect(m.configuredNodes).toBe(3);
    expect(m.onlineNodes).toEqual(['FOG-02', 'FOG-03']);
    expect(m.offlineNodes).toEqual(['FOG-01']);
    expect(m.notReporting).toEqual(['FOG-01']);
    expect([m.events, m.alerts, m.peerAlerts, m.criticalAlerts]).toEqual([200, 4, 6, 2]);
  });

  it('shows N/A (null), never 0, when no node reports a figure', () => {
    const m = overviewMetrics(NODES.map(offlineState));

    expect([m.events, m.alerts, m.peerAlerts, m.criticalAlerts]).toEqual([null, null, null, null]);
    expect(severityCounts(NODES.map(offlineState))).toBeNull();
  });

  it('counts each round once, preferring its origin node\'s result', () => {
    const states = all();
    const rounds = distinctRounds(states);

    expect(rounds).toHaveLength(1);
    expect(rounds[0].computedBy).toBe('FOG-02');
    expect(overviewMetrics(states).finalOutcomes.confirmed).toBe(1);
  });

  it('sums alert severities from the nodes\' own counts', () => {
    expect(severityCounts(all())).toEqual({ info: 0, low: 0, medium: 0, high: 3, critical: 3 });
  });

  it('builds an hourly timeline from the nodes that answered', () => {
    const series = timelineSeries([onlineState(NODES[0]), offlineState(NODES[1])], 24, NOW);

    expect(series.labels).toHaveLength(24);
    expect(series.labels.at(-1)).toBe('15:00');
    expect(series.perNode.map((n) => n.nodeId)).toEqual(['FOG-01']);
    expect(series.perNode[0].counts[22]).toBe(5); // 14:00 bucket
    expect(series.perSource.suricata[22]).toBe(5);
  });

  describe('collaborative status (as the origin node reports it)', () => {
    const round = (extra: Record<string, unknown>) => parseRoundList([roundJson(1, 'FOG-02', 'FOG-02', extra)])[0];

    it.each([
      [[], 'not_voted', 'Not put to a vote'],
      [[{ status: 'final', outcome: 'confirmed' }], 'confirmed', 'Collaboratively confirmed'],
      [[{ status: 'final', outcome: 'rejected' }], 'rejected', 'Rejected by peers'],
      [[{ status: 'provisional', outcome: 'confirmed', closed_at: null }], 'voting', 'Voting: provisional (round 1)'],
      [[{ status: 'quorum_reached', outcome: 'confirmed', closed_at: null }], 'voting', 'Voting: quorum reached (round 1)'],
      [[{ status: 'insufficient_participation', outcome: null, voters: ['FOG-01'], abstain_count: 0 }],
       'insufficient', 'Insufficient participation (round 1)'],
    ])('%#', (extras, kind, label) => {
      const status = collaborativeStatus((extras as Record<string, unknown>[]).map(round));
      expect(status.kind).toBe(kind);
      expect(status.label).toBe(label);
    });
  });

  it('distinguishes locally detected alerts from collaboratively confirmed ones', () => {
    const states = [
      onlineState(NODES[0], { alerts: [alertJson('FOG-01', 2, { assessment: 'locally_detected_threat' })], rounds: [] }),
      onlineState(NODES[1]),
      onlineState(NODES[2]),
    ];
    const rows = alertRows(states);

    expect(rows.map((r) => [r.alert.originNodeId, r.confirmed, r.collaborative.kind])).toEqual([
      ['FOG-01', false, 'not_voted'],
      ['FOG-02', true, 'confirmed'],
    ]);
  });

  it('filters alerts by severity, node and status', () => {
    const states = [
      onlineState(NODES[0], { alerts: [alertJson('FOG-01', 2, { severity: 'low' })], rounds: [] }),
      onlineState(NODES[1]),
    ];
    const rows = alertRows(states);

    expect(filterAlerts(rows, { severities: ['critical'], nodes: [], statuses: [] })).toHaveLength(1);
    expect(filterAlerts(rows, { severities: [], nodes: ['FOG-01'], statuses: [] })[0].alert.originNodeId).toBe('FOG-01');
    expect(filterAlerts(rows, { severities: [], nodes: [], statuses: ['confirmed'] })[0].alert.originNodeId).toBe('FOG-02');
    expect(filterAlerts(rows, { severities: ['info'], nodes: [], statuses: [] })).toEqual([]);
    expect(filterAlerts(rows, { severities: [], nodes: [], statuses: [] })).toHaveLength(2);
  });

  it('separates provisional and final results in the voting view', () => {
    const open = roundJson(2, 'FOG-01', 'FOG-01', { status: 'quorum_reached', closed_at: null, round_id: 'b'.repeat(64) });
    const failed = roundJson(3, 'FOG-03', 'FOG-03', { status: 'insufficient_participation', outcome: null,
      voters: ['FOG-01'], abstain_count: 0, round_id: 'c'.repeat(64) });
    const rows = votingRows([onlineState(NODES[0], { rounds: [open, failed] })]);

    const byStatus = Object.fromEntries(rows.map((r) => [r.round.status, r]));
    expect(byStatus['quorum_reached'].provisionalResult).toBe('confirmed');
    expect(byStatus['quorum_reached'].finalResult).toBeNull();
    expect(byStatus['quorum_reached'].quorumReached).toBe(true);
    expect(byStatus['insufficient_participation'].provisionalResult).toBeNull();
    expect(byStatus['insufficient_participation'].finalResult).toBe('no result');
    expect(byStatus['insufficient_participation'].missing).toEqual(['FOG-02']);
  });

  it('keeps every node\'s own result: nodes can disagree', () => {
    const states = [
      onlineState(NODES[1], { rounds: [roundJson(1, 'FOG-02', 'FOG-02', { status: 'insufficient_participation',
        outcome: null, voters: ['FOG-03'], abstain_count: 1, confirm_count: 0 })] }),
      onlineState(NODES[2], { rounds: [roundJson(1, 'FOG-02', 'FOG-03')] }),
    ];
    const rows = votingRows(states);

    expect(rows.map((r) => [r.round.computedBy, r.round.status])).toEqual([
      ['FOG-02', 'insufficient_participation'], ['FOG-03', 'final'],
    ]);
  });

  it('reports health as N/A when a node does not provide it', () => {
    const rows = healthRows([offlineState(NODES[0]), onlineState(NODES[1]), emptyState(NODES[2])]);

    expect(rows[0]).toMatchObject({ api: 'unavailable', database: null, suricata: null, responseMs: null });
    expect(rows[1]).toMatchObject({ api: 'available', database: 'ok', suricata: 'running', zeek: 'disabled',
                                    peersOnline: 2, responseMs: 12 });
    expect(rows[2].api).toBe('not checked yet');
  });

  it('handles empty answers', () => {
    const states = NODES.map((n) => onlineState(n, { alerts: [], rounds: [] }));

    expect(alertRows(states)).toEqual([]);
    expect(votingRows(states)).toEqual([]);
    expect(overviewMetrics(states).rounds).toBe(0);
  });
});
