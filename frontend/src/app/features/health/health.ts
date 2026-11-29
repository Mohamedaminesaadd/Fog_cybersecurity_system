import { Component, computed, inject } from '@angular/core';
import { ChartConfiguration } from 'chart.js';

import { ClockService } from '../../core/services/clock.service';
import { healthRows } from '../../core/services/derive';
import { MonitoringService, NodeState, isOnline } from '../../core/services/monitoring.service';
import { ChartComponent } from '../../shared/components/chart';
import { StatusBadgeComponent } from '../../shared/components/status-badge';
import { AgoPipe } from '../../shared/pipes/ago.pipe';
import { NaPipe } from '../../shared/pipes/na.pipe';
import { NODE_COLOURS } from '../overview/overview';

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

@Component({
  selector: 'app-health',
  imports: [ChartComponent, StatusBadgeComponent, AgoPipe, NaPipe],
  templateUrl: './health.html',
  styles: `
    .problems { white-space: normal; color: var(--fs-warn); font-size: 12px; max-width: 360px; }
    .error { white-space: normal; color: var(--fs-bad); font-size: 12px; max-width: 360px; }
    .matrix td, .matrix th { text-align: center; }
  `,
})
export class HealthPage {
  private readonly monitoring = inject(MonitoringService);
  protected readonly clock = inject(ClockService);
  protected readonly rows = computed(() => healthRows(this.monitoring.states()));
  protected readonly matrix = computed(() => connectivityMatrix(this.monitoring.states()));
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
          tension: 0.25,
        })),
      },
      options: {
        plugins: { legend: { position: 'bottom' } },
        scales: { x: { title: { display: true, text: 'poll (0 = latest)' } },
                  y: { beginAtZero: true, title: { display: true, text: 'ms' } } },
      },
    };
  });
}
