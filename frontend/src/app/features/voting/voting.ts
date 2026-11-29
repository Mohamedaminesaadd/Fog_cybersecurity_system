import { Component, computed, inject, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { MatButtonToggleModule } from '@angular/material/button-toggle';
import { ChartConfiguration } from 'chart.js';

import { VotingRow, overviewMetrics, votingRows } from '../../core/services/derive';
import { MonitoringService } from '../../core/services/monitoring.service';
import { ChartComponent } from '../../shared/components/chart';
import { KpiCardComponent } from '../../shared/components/kpi-card';
import { StatePanelComponent } from '../../shared/components/state-panel';
import { StatusBadgeComponent } from '../../shared/components/status-badge';
import { ShortIdPipe } from '../../shared/pipes/na.pipe';

export const DECISION_COLOURS = { confirm: '#f46a6a', reject: '#50a5f1', abstain: '#8c9aad' };

/** Stacked confirm/reject/abstain bars, one per round, from the rows given (normally the origin's view). */
export function votesChart(rows: VotingRow[], max = 20): ChartConfiguration {
  const shown = rows.slice(0, max).reverse();
  const labels = shown.map((r) => `${r.round.alertId.slice(0, 8)}… r${r.round.round}`);
  return {
    type: 'bar',
    data: {
      labels,
      datasets: [
        { label: 'Confirm', data: shown.map((r) => r.round.confirmCount), backgroundColor: DECISION_COLOURS.confirm, stack: 'v' },
        { label: 'Reject', data: shown.map((r) => r.round.rejectCount), backgroundColor: DECISION_COLOURS.reject, stack: 'v' },
        { label: 'Abstain', data: shown.map((r) => r.round.abstainCount), backgroundColor: DECISION_COLOURS.abstain, stack: 'v' },
      ],
    },
    options: {
      plugins: { legend: { position: 'bottom' }, tooltip: { mode: 'index', intersect: false } },
      scales: { x: { stacked: true }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 }, title: { display: true, text: 'votes' } } },
    },
  };
}

@Component({
  selector: 'app-voting',
  imports: [DatePipe, MatButtonToggleModule, ChartComponent, KpiCardComponent, StatePanelComponent,
            StatusBadgeComponent, ShortIdPipe],
  templateUrl: './voting.html',
  styles: `
    .toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; }
    .provisional { color: var(--fs-warn); }
    .final { font-weight: 600; }
    td.voters { white-space: normal; min-width: 140px; }
  `,
})
export class VotingPage {
  private readonly monitoring = inject(MonitoringService);
  protected readonly view = signal<'origin' | 'all'>('origin');
  protected readonly waiting = computed(() => this.monitoring.states().every((s) => s.health === null));
  protected readonly allRows = computed(() => votingRows(this.monitoring.states()));
  protected readonly originRows = computed(() => this.allRows().filter((r) => r.round.computedBy === r.round.originNodeId));
  protected readonly rows = computed(() => (this.view() === 'origin' ? this.originRows() : this.allRows()));
  protected readonly metrics = computed(() => overviewMetrics(this.monitoring.states()));
  protected readonly open = computed(() => this.metrics().roundStatuses.provisional + this.metrics().roundStatuses.quorum_reached);
  protected readonly chart = computed(() => votesChart(this.originRows()));
  protected readonly statusChart = computed<ChartConfiguration>(() => {
    const s = this.metrics().roundStatuses;
    return {
      type: 'doughnut',
      data: {
        labels: ['Provisional', 'Quorum reached', 'Final', 'Insufficient participation'],
        datasets: [{ data: [s.provisional, s.quorum_reached, s.final, s.insufficient_participation],
                     backgroundColor: ['#f1b44c', '#a78bfa', '#34c38f', '#8c9aad'], borderWidth: 0 }],
      },
      options: { cutout: '62%', plugins: { legend: { position: 'bottom' } } },
    };
  });
}
