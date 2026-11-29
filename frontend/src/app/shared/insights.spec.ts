import { parseHealthReport } from '../core/models/node.model';
import { NODES, healthJson, offlineState, ok, onlineState } from '../../testing/fixtures';
import { clusterSummary, connectivityMatrix, linkState, nodeCard } from './insights';

describe('Node cards', () => {
  it('carry what GET /health and GET /status report, and nothing for an offline node', () => {
    const online = nodeCard(onlineState(NODES[1]));
    const offline = nodeCard(offlineState(NODES[0]));

    expect(online).toMatchObject({ online: true, name: 'fog-02', suricata: 'running', zeek: 'disabled', events: 100,
                                   version: '0.1.0', uptimeSeconds: 3600, latencyMs: 12, peersOnline: 2, peersTotal: 2 });
    expect(offline).toMatchObject({ online: false, checked: true, suricata: null, events: null, version: null,
                                    latencyMs: null, peersTotal: null });
  });
});

describe('Peer links', () => {
  it('are up only when both ends see each other online', () => {
    expect(linkState('online', 'online')).toBe('up');
    expect(linkState('online', 'offline')).toBe('partial');
    expect(linkState(null, 'online')).toBe('partial');
    expect(linkState('offline', null)).toBe('down');
    expect(linkState(null, 'unknown')).toBe('unknown');
  });

  it('are unknown from a node that does not answer', () => {
    const { cells } = connectivityMatrix([offlineState(NODES[0]), onlineState(NODES[1])]);

    expect(cells['FOG-01']['FOG-02']).toBeNull();
    expect(cells['FOG-02']['FOG-01']).toBe('online');
    expect(cells['FOG-02']['FOG-02']).toBe('self');
  });
});

describe('Cluster summary', () => {
  it('is operational when every node answers without problems', () => {
    const summary = clusterSummary(NODES.map((n) => onlineState(n)));

    expect(summary).toMatchObject({ state: 'operational', online: 3, total: 3, suricataRunning: 3, zeekRunning: 0,
                                    peerLinks: { up: 6, total: 6 } });
    expect(summary.lastAlert).toEqual(new Date('2026-11-28T14:51:00Z'));
  });

  it('is degraded with an offline node, or a node reporting problems', () => {
    const offline = clusterSummary([offlineState(NODES[0]), onlineState(NODES[1]), onlineState(NODES[2])]);
    const problem = onlineState(NODES[2]);
    problem.health = ok(parseHealthReport(healthJson('FOG-03', { status: 'degraded', problems: ['database slow'] })));
    const reporting = clusterSummary([onlineState(NODES[0]), onlineState(NODES[1]), problem]);

    expect(offline.state).toBe('degraded');
    expect(offline.detail).toBe('FOG-01 not answering');
    expect(reporting.state).toBe('degraded');
    expect(reporting.detail).toBe('FOG-03 reporting problems');
  });

  it('is down when no node answers, and checking before any answer', () => {
    const down = clusterSummary(NODES.map(offlineState));
    const checking = clusterSummary(NODES.map((n) => ({ ...offlineState(n), health: null })));

    expect(down).toMatchObject({ state: 'down', online: 0, peerLinks: null, lastAlert: null });
    expect(checking.state).toBe('checking');
  });
});
