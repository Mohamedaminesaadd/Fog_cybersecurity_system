import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { Type } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';

import { parseEventList } from '../core/models/event.model';
import { MonitoringService, NodeState } from '../core/services/monitoring.service';
import {
  MonitoringStub, NODES, alertJson, eventJson, failed, offlineState, ok, onlineState, roundJson,
} from '../../testing/fixtures';
import { AlertsPage } from './alerts/alerts';
import { EventsPage } from './events/events';
import { HealthPage } from './health/health';
import { NodeDetailPage } from './nodes/node-detail';
import { NodesPage } from './nodes/nodes';
import { OverviewPage } from './overview/overview';
import { VotingPage, votesChart } from './voting/voting';
import { votingRows } from '../core/services/derive';

let stub: MonitoringStub;

async function render<T>(component: Type<T>, states: NodeState[], inputs: Record<string, unknown> = {}): Promise<ComponentFixture<T>> {
  stub = new MonitoringStub();
  stub.states.set(states);
  TestBed.configureTestingModule({
    imports: [component],
    providers: [provideRouter([]), provideHttpClient(), provideHttpClientTesting(),
                { provide: MonitoringService, useValue: stub }],
  });
  const fixture = TestBed.createComponent(component);
  for (const [name, value] of Object.entries(inputs)) fixture.componentRef.setInput(name, value);
  await fixture.whenStable();
  return fixture;
}

/** Visible text of an element, one space between text nodes (jsdom has no layout-aware innerText). */
function textOf(element: Element): string {
  const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
  const parts: string[] = [];
  while (walker.nextNode()) {
    const part = walker.currentNode.textContent!.trim();
    if (part) parts.push(part);
  }
  return parts.join(' ');
}

const text = (fixture: ComponentFixture<unknown>): string => textOf(fixture.nativeElement as HTMLElement);

const allOnline = () => NODES.map((n) => onlineState(n));

describe('Overview page', () => {
  it('shows real figures from the reachable nodes', async () => {
    const fixture = await render(OverviewPage, allOnline());
    const page = text(fixture);

    expect(page).toContain('Fog nodes 3');
    expect(page).toContain('Online 3');
    expect(page).toContain('Total events 300');
    expect(page).toContain('Critical alerts 3');
    expect(page).toContain('FOG-02 IDS signature 203.0.113.10 critical Collaboratively confirmed'); // recent alerts
    expect(page).not.toContain('Totals include');
  });

  it('says which nodes are missing from the totals when some are offline', async () => {
    const fixture = await render(OverviewPage, [offlineState(NODES[0]), onlineState(NODES[1]), offlineState(NODES[2])]);
    const page = text(fixture);

    expect(page).toContain('Offline 2');
    expect(page).toContain('Total events 100');
    expect(page).toContain('No figures from FOG-01, FOG-03');
  });

  it('shows N/A rather than zero when every node is offline', async () => {
    const fixture = await render(OverviewPage, NODES.map(offlineState));
    const page = text(fixture);

    expect(page).toContain('Total events N/A');
    expect(page).toContain('Security alerts N/A');
    expect(page).toContain('No security alert');
  });

  it('shows a loading state before any node has answered', async () => {
    const fixture = await render(OverviewPage, NODES.map((node) => ({ ...offlineState(node), health: null })));

    expect(text(fixture)).toContain('Contacting the fog nodes');
  });
});

describe('Fog nodes pages', () => {
  it('shows one card per node, online or offline', async () => {
    const fixture = await render(NodesPage, [offlineState(NODES[0]), onlineState(NODES[1]), onlineState(NODES[2])]);
    const cards = (fixture.nativeElement as HTMLElement).querySelectorAll('article');
    const fog1 = textOf(cards[0]);
    const fog2 = textOf(cards[1]);

    expect(cards).toHaveLength(3);
    expect(fog1).toContain('offline');
    expect(fog1).toContain('10.8.0.1');
    expect(fog1).toContain('Suricata collector N/A');
    expect(fog1).toContain('unreachable');
    expect(fog2).toContain('online');
    expect(fog2).toContain('Events 100');
    expect(fog2).toContain('Suricata collector running');
  });

  it('shows the detail of one node, and an unknown node clearly', async () => {
    const fixture = await render(NodeDetailPage, allOnline(), { id: 'FOG-02' });
    expect(text(fixture)).toContain('http://10.8.0.3:8800');
    expect(text(fixture)).toContain('collector:suricata');

    fixture.componentRef.setInput('id', 'FOG-09');
    await fixture.whenStable();
    expect(text(fixture)).toContain('Unknown node');
  });
});

describe('Security events page', () => {
  it('queries each node with the filters and lists the merged events', async () => {
    const states = allOnline();
    stub = new MonitoringStub();
    const fixture = await render(EventsPage, states);
    const events = (node: string, n: number) => ok(parseEventList({ node_id: node, events: [eventJson(node, n)] }));
    stub.eventAnswers = [
      { node: NODES[0], result: events('FOG-01', 1) },
      { node: NODES[1], result: events('FOG-02', 2) },
      { node: NODES[2], result: failed('timeout after 5000 ms') },
    ];
    const page = fixture.componentInstance as EventsPage;
    (page as any).form.patchValue({ source: 'suricata', protocol: 'TCP', sourceIp: '203.0.113.10' });
    page.search();
    await fixture.whenStable();

    const call = stub.eventCalls.at(-1) as { nodes: string[]; filter: Record<string, unknown> };
    expect(call.nodes).toEqual(['FOG-01', 'FOG-02', 'FOG-03']);
    expect(call.filter).toMatchObject({ source: 'suricata', protocol: 'tcp', sourceIp: '203.0.113.10', limit: 200 });
    expect((call.filter['since'] as Date).getTime()).toBeGreaterThan(Date.now() - 24 * 3600_000 - 1000);
    const rows = (fixture.nativeElement as HTMLElement).querySelectorAll('tr.mat-mdc-row');
    expect(rows).toHaveLength(2);
    expect(text(fixture)).toContain('FOG-03: timeout after 5000 ms');
  });

  it('does not query anything with an invalid IP address', async () => {
    const fixture = await render(EventsPage, allOnline());
    const calls = stub.eventCalls.length;
    const page = fixture.componentInstance as EventsPage;
    (page as any).form.patchValue({ destinationIp: 'not-an-ip' });
    page.search();
    await fixture.whenStable();

    expect(stub.eventCalls.length).toBe(calls);
    expect(text(fixture)).toContain('Not an IP address');
  });

  it('skips offline nodes and shows an empty result clearly', async () => {
    const fixture = await render(EventsPage, [onlineState(NODES[0]), offlineState(NODES[1]), onlineState(NODES[2])]);
    const call = stub.eventCalls.at(-1) as { nodes: string[] };

    expect(call.nodes).toEqual(['FOG-01', 'FOG-03']);
    expect(text(fixture)).toContain('Not queried (offline): FOG-02');
    expect(text(fixture)).toContain('No event matches');
  });
});

describe('Security alerts page', () => {
  const states = () => [
    onlineState(NODES[0], { alerts: [alertJson('FOG-01', 2, { severity: 'low', assessment: 'locally_detected_threat' })],
                             rounds: [] }),
    onlineState(NODES[1]),
    offlineState(NODES[2]),
  ];

  it('distinguishes local detections from collaborative confirmations', async () => {
    const fixture = await render(AlertsPage, states());
    const rows = (fixture.nativeElement as HTMLElement).querySelectorAll('tr.mat-mdc-row');
    const byOrigin = Object.fromEntries([...rows].map((r) => [r.children[1].textContent!.trim(), textOf(r)]));

    expect(rows).toHaveLength(2);
    expect(byOrigin['FOG-02']).toContain('Collaboratively confirmed');
    expect(byOrigin['FOG-01']).toContain('Locally detected threat');
    expect(byOrigin['FOG-01']).toContain('Not put to a vote');
    expect(text(fixture)).toContain('FOG-03: unreachable');
  });

  it('filters by severity, node and status', async () => {
    const fixture = await render(AlertsPage, states());
    const page = fixture.componentInstance as any;
    const count = async () => { await fixture.whenStable(); return (fixture.nativeElement as HTMLElement).querySelectorAll('tr.mat-mdc-row').length; };

    page.severityFilter.set(['critical']);
    expect(await count()).toBe(1);
    page.severityFilter.set([]);
    page.nodeFilter.set(['FOG-01']);
    expect(await count()).toBe(1);
    page.nodeFilter.set([]);
    page.statusFilter.set(['confirmed']);
    expect(await count()).toBe(1);
    page.statusFilter.set(['rejected']);
    expect(await count()).toBe(0);
    expect(text(fixture)).toContain('No alert matches these filters');
  });

  it('opens a details panel with the origin node\'s voting rounds', async () => {
    const fixture = await render(AlertsPage, states());
    const row = [...(fixture.nativeElement as HTMLElement).querySelectorAll('tr.mat-mdc-row')]
      .find((r) => r.textContent!.includes('FOG-02')) as HTMLElement;
    row.click();
    await fixture.whenStable();
    const panel = textOf((fixture.nativeElement as HTMLElement).querySelector('aside')!);

    expect(panel).toContain('Synthetic alert 1');
    expect(panel).toContain('Collaboratively confirmed threat');
    expect(panel).toContain('Round 1');
    expect(panel).toContain('1 confirm · 0 reject · 1 abstain');
  });

  it('shows an empty state when no node has alerts', async () => {
    const fixture = await render(AlertsPage, NODES.map((n) => onlineState(n, { alerts: [], rounds: [] })));

    expect(text(fixture)).toContain('No security alert');
  });
});

describe('Collaborative voting page', () => {
  it('shows provisional and final results separately, as each node reports them', async () => {
    const open = roundJson(2, 'FOG-01', 'FOG-01', { status: 'provisional', closed_at: null, round_id: 'b'.repeat(64),
                                                    voters: ['FOG-02'], confirm_count: 1, abstain_count: 0 });
    const fixture = await render(VotingPage, [onlineState(NODES[0], { rounds: [open] }), onlineState(NODES[1]),
                                              onlineState(NODES[2])]);
    const rows = [...(fixture.nativeElement as HTMLElement).querySelectorAll('tbody tr')].map((r) => textOf(r));

    const provisional = rows.find((r) => r.includes('provisional'))!;
    const final = rows.find((r) => r.includes('final'))!;
    expect(provisional).toContain('confirmed (may change)');
    expect(provisional).toContain('1/2');
    expect(provisional).toContain('not reached');
    expect(provisional).toContain('missing FOG-03');
    expect(final).toContain('confirmed');
    expect(final).not.toContain('may change');
  });

  it('can show every node\'s result for a round', async () => {
    const fixture = await render(VotingPage, NODES.map((n) => onlineState(n)));
    const page = fixture.componentInstance as any;
    expect((fixture.nativeElement as HTMLElement).querySelectorAll('tbody tr')).toHaveLength(1); // origin view
    page.view.set('all');
    await fixture.whenStable();

    expect((fixture.nativeElement as HTMLElement).querySelectorAll('tbody tr')).toHaveLength(3);
  });

  it('charts the votes reported by the origin node', () => {
    const rows = votingRows(NODES.map((n) => onlineState(n))).filter((r) => r.round.computedBy === r.round.originNodeId);
    const chart = votesChart(rows);

    expect(chart.data.datasets.map((d) => [d.label, d.data])).toEqual([['Confirm', [1]], ['Reject', [0]], ['Abstain', [1]]]);
  });

  it('shows an empty state without rounds', async () => {
    const fixture = await render(VotingPage, NODES.map((n) => onlineState(n, { alerts: [], rounds: [] })));

    expect(text(fixture)).toContain('No voting round');
  });
});

describe('System health page', () => {
  it('reports what each node exposes and N/A otherwise', async () => {
    const fixture = await render(HealthPage, [offlineState(NODES[0]), onlineState(NODES[1]), onlineState(NODES[2])]);
    const rows = [...(fixture.nativeElement as HTMLElement).querySelectorAll('tbody tr')].map((r) => textOf(r));

    expect(rows[0]).toContain('unavailable');
    expect(rows[0]).toContain('N/A');
    expect(rows[0]).toContain('unreachable');
    expect(rows[1]).toContain('available');
    expect(rows[1]).toContain('12 ms');
    expect(rows[1]).toContain('running');
    expect(rows[1]).toContain('disabled');
    expect(rows[1]).toContain('2/2');
  });
});
