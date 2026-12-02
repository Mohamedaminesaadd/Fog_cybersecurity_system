import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, TestRequest, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';

import { readOnlyInterceptor } from '../interceptors/read-only.interceptor';
import { MonitoringService, isOnline } from './monitoring.service';
import { NodeDiscoveryService } from './node-discovery.service';
import {
  NODES, alertsJson, healthJson, nodesJson, statusJson, timelineJson,
} from '../../../testing/fixtures';

const BASE: Record<string, string> = { 'FOG-01': 'http://10.8.0.1:8800', 'FOG-02': 'http://10.8.0.3:8800',
                                        'FOG-03': 'http://10.8.0.4:8800' };

describe('MonitoringService (polling each node independently)', () => {
  let http: HttpTestingController;
  let monitoring: MonitoringService;

  beforeEach(() => {
    vi.useFakeTimers();
    localStorage.clear();
    TestBed.configureTestingModule({
      providers: [provideHttpClient(withInterceptors([readOnlyInterceptor])), provideHttpClientTesting()],
    });
    http = TestBed.inject(HttpTestingController);
    TestBed.inject(NodeDiscoveryService).nodes.set(NODES); // the synthetic cluster, not the deployed list
    monitoring = TestBed.inject(MonitoringService);
  });

  afterEach(() => {
    monitoring.stop();
    vi.useRealTimers();
  });

  const pending = (node: string, path: string): TestRequest[] =>
    http.match((r) => r.url === BASE[node] + path);

  function answerEverything(node: string): void {
    pending(node, '/health').forEach((r) => r.flush(healthJson(node)));
    pending(node, '/nodes').forEach((r) => r.flush(nodesJson(node)));
    pending(node, '/status').forEach((r) => r.flush(statusJson(node)));
    pending(node, '/alerts').forEach((r) => r.flush(alertsJson(node, [])));
    pending(node, '/rounds').forEach((r) => r.flush([]));
    pending(node, '/events/timeline').forEach((r) => r.flush(timelineJson(node, [])));
  }

  it('queries every node on start', () => {
    monitoring.start();
    vi.advanceTimersByTime(0);

    for (const node of Object.keys(BASE)) expect(pending(node, '/health')).toHaveLength(1);
  });

  it('marks online and offline nodes, and does not ask an offline node anything else', () => {
    monitoring.start();
    vi.advanceTimersByTime(0);
    pending('FOG-01', '/health')[0].error(new ProgressEvent('error'), { status: 0 });
    answerEverything('FOG-02');
    answerEverything('FOG-03');

    const states = monitoring.states();
    expect(states.map((s) => [s.node.id, isOnline(s)])).toEqual([['FOG-01', false], ['FOG-02', true], ['FOG-03', true]]);
    expect(states[0].health?.error).toContain('unreachable');
    expect(states[0].lastSuccess).toBeNull();
    expect(states[1].status?.data?.storage['events']).toBe(100);
    expect(states[1].lastSuccess).not.toBeNull();
    for (const path of ['/nodes', '/status', '/alerts', '/rounds']) {
      expect(pending('FOG-01', path)).toHaveLength(0); // no pile-up of timeouts on an offline node
    }
  });

  it('keeps updating the other nodes while one node never answers', () => {
    monitoring.start();
    vi.advanceTimersByTime(0);
    const first = pending('FOG-01', '/health')[0];
    answerEverything('FOG-02');
    answerEverything('FOG-03');
    // FOG-01 does not answer: its request times out after 5 s; 15 s later every node is polled again.
    vi.advanceTimersByTime(15_000);
    const fog1 = pending('FOG-01', '/health');

    expect(pending('FOG-02', '/health')).toHaveLength(1);
    expect(pending('FOG-03', '/health')).toHaveLength(1);
    expect(first.cancelled).toBe(true); // ended by the timeout, not left hanging
    expect(fog1.filter((r) => !r.cancelled)).toHaveLength(1); // one new request, never two at once
  });

  it('times out a silent node and reports it offline', () => {
    monitoring.start();
    vi.advanceTimersByTime(0);
    answerEverything('FOG-02');
    answerEverything('FOG-03');
    vi.advanceTimersByTime(5_001); // requestTimeoutSeconds = 5

    expect(monitoring.state('FOG-01')?.health?.error).toBe('timeout after 5000 ms');
    expect(isOnline(monitoring.state('FOG-01')!)).toBe(false);
  });

  it('never overlaps polls of the same node', () => {
    monitoring.start();
    vi.advanceTimersByTime(0);
    monitoring.refresh();
    monitoring.refresh();

    expect(pending('FOG-02', '/health')).toHaveLength(1);
  });

  it('stops cleanly: requests in flight are cancelled and no new poll starts', () => {
    monitoring.start();
    vi.advanceTimersByTime(0);
    const inFlight = pending('FOG-01', '/health');
    monitoring.stop();
    vi.advanceTimersByTime(60_000);

    expect(inFlight[0].cancelled).toBe(true);
    expect(monitoring.running()).toBe(false);
    http.match(() => true).forEach((r) => expect(r.cancelled).toBe(true));
  });

  it('restarts the timer when the interval changes and remembers it', () => {
    monitoring.start();
    vi.advanceTimersByTime(0);
    Object.keys(BASE).forEach(answerEverything);
    monitoring.setInterval(60);
    vi.advanceTimersByTime(0); // a new interval polls at once

    expect(pending('FOG-02', '/health')).toHaveLength(1);
    expect(localStorage.getItem('fogshield.refreshIntervalSeconds')).toBe('60');
    Object.keys(BASE).forEach(answerEverything);
    vi.advanceTimersByTime(15_000);
    expect(pending('FOG-02', '/health')).toHaveLength(0); // the old 15 s timer is gone
    monitoring.setInterval(7); // not an offered choice: ignored
    expect(monitoring.intervalSeconds()).toBe(60);
  });

  it('records the response time history of each node', () => {
    monitoring.start();
    vi.advanceTimersByTime(0);
    answerEverything('FOG-02');

    expect(monitoring.state('FOG-02')!.latency).toHaveLength(1);
    expect(monitoring.state('FOG-01')!.latency).toHaveLength(0);
  });

  it('pauses while the page is hidden', () => {
    const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
    monitoring.start();
    vi.advanceTimersByTime(30_000);
    expect(http.match(() => true)).toHaveLength(0);

    hidden.mockReturnValue(false);
    document.dispatchEvent(new Event('visibilitychange'));
    vi.advanceTimersByTime(0);
    expect(pending('FOG-01', '/health')).toHaveLength(1);
  });
});
