import { Component, computed, inject } from '@angular/core';
import { DatePipe } from '@angular/common';
import { ChartConfiguration } from 'chart.js';

import { ComponentStatus } from '../../core/models/node.model';
import { ClockService } from '../../core/services/clock.service';
import { HealthRow, healthRows } from '../../core/services/derive';
import { MonitoringService, NodeState, isOnline } from '../../core/services/monitoring.service';
import { ChartComponent } from '../../shared/components/chart';
import { IconComponent } from '../../shared/components/icon';
import { PageHeaderComponent } from '../../shared/components/page-header';
import { StatePanelComponent } from '../../shared/components/state-panel';
import { StatusBadgeComponent } from '../../shared/components/status-badge';
import { connectivityMatrix } from '../../shared/insights';
import { AgoPipe } from '../../shared/pipes/ago.pipe';
import { DurationPipe, NaPipe } from '../../shared/pipes/na.pipe';
import { NODE_COLOURS } from '../../shared/theme/palette';

export { connectivityMatrix } from '../../shared/insights';

export type HealthVerdict = 'checking' | 'unreachable' | 'degraded' | 'healthy';

/** One word for a node's health, from what it reports (a disabled collector is a configuration, not a fault). */
export function healthVerdict(row: HealthRow): HealthVerdict {
  if (row.api === 'not checked yet') return 'checking';
  if (row.api === 'unavailable') return 'unreachable';
  if (row.nodeStatus === 'degraded' || row.database === 'unavailable' || row.problems.length) return 'degraded';
  return 'healthy';
}

const VERDICTS: Record<HealthVerdict, { label: string; icon: string }> = {
  checking: { label: 'Not checked yet', icon: 'clock' },
  unreachable: { label: 'Unreachable', icon: 'x-circle' },
  degraded: { label: 'Degraded', icon: 'alert-triangle' },
  healthy: { label: 'Healthy', icon: 'check-circle' },
};

/** Each node's supervised components (GET /status): matrix[component][node], null when not reported. */
export function componentMatrix(states: NodeState[]): {
  names: string[]; ids: string[]; cells: Record<string, Record<string, ComponentStatus | null>>;
} {
  const ids = states.map((s) => s.node.id);
  const reported = new Map<string, ComponentStatus[]>();
  for (const state of states) {
    if (isOnline(state) && state.status?.ok) reported.set(state.node.id, state.status.data!.components);
  }
  const names = [...new Set([...reported.values()].flat().map((c) => c.name))].sort();
  const cells: Record<string, Record<string, ComponentStatus | null>> = {};
  for (const name of names) {
    cells[name] = Object.fromEntries(ids.map((id) => [id, reported.get(id)?.find((c) => c.name === name) ?? null]));
  }
  return { names, ids, cells };
}

@Component({
  selector: 'app-health',
  imports: [DatePipe, ChartComponent, IconComponent, PageHeaderComponent, StatePanelComponent, StatusBadgeComponent,
            AgoPipe, DurationPipe, NaPipe],
  templateUrl: './health.html',
  styleUrl: './health.scss',
})
export class HealthPage {
  private readonly monitoring = inject(MonitoringService);
  protected readonly clock = inject(ClockService);
  protected readonly verdicts = VERDICTS;
  protected readonly rows = computed(() => healthRows(this.monitoring.states())
    .map((row) => ({ ...row, verdict: healthVerdict(row) })));
  protected readonly matrix = computed(() => connectivityMatrix(this.monitoring.states()));
  protected readonly components = computed(() => componentMatrix(this.monitoring.states()));
  /** What each node reports about itself (GET /health and GET /status); null where it does not. */
  protected readonly system = computed(() => this.monitoring.states().map((state) => {
    const health = state.health?.ok ? state.health.data! : null;
    const status = isOnline(state) && state.status?.ok ? state.status.data! : null;
    return {
      nodeId: state.node.id,
      version: health?.version ?? null,
      startedAt: health?.startedAt ?? null,
      uptimeSeconds: health?.uptimeSeconds ?? null,
      publishQueue: status?.publishQueue ?? null,
      outbox: health ? Object.values(health.outbox).reduce((a, b) => a + b, 0) : null,
      events: status?.storage['events'] ?? null,
      alerts: status?.storage['alerts'] ?? null,
    };
  }));
  protected readonly hasLatency = computed(() => this.monitoring.states().some((s) => s.latency.length > 0));
  protected readonly latencyChart = computed<ChartConfiguration>(() => {
    const states = this.monitoring.states();
    const length = Math.max(0, ...states.map((s) => s.latency.length));
    return {
      type: 'line',
      data: {
        labels: Array.from({ length }, (_, i) => `${i - length + 1}`),
        datasets: states.map((state, i) => ({
          label: state.node.id,
          // Right-aligned history: missing samples stay empty instead of being invented.
          data: [...Array(length - state.latency.length).fill(null), ...state.latency.map((l) => l.ms)],
          borderColor: NODE_COLOURS[i % NODE_COLOURS.length],
          backgroundColor: NODE_COLOURS[i % NODE_COLOURS.length],
          spanGaps: false,
          tension: 0.35,
          pointRadius: 2.5,
        })),
      },
      options: {
        interaction: { mode: 'index', intersect: false },
        plugins: { legend: { position: 'bottom' } },
        scales: { x: { grid: { display: false }, title: { display: true, text: 'poll (0 = latest)' } },
                  y: { beginAtZero: true, title: { display: true, text: 'ms' } } },
      },
    };
  });
}
