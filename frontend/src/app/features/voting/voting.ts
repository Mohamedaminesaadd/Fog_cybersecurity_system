import { Component, computed, inject, signal } from '@angular/core';
import { MatButtonToggleModule } from '@angular/material/button-toggle';
import { ChartConfiguration } from 'chart.js';

import { VotingRow, overviewMetrics, votingRows } from '../../core/services/derive';
import { MonitoringService } from '../../core/services/monitoring.service';
import { ChartComponent } from '../../shared/components/chart';
import { KpiCardComponent } from '../../shared/components/kpi-card';
import { PageHeaderComponent } from '../../shared/components/page-header';
import { RoundTileComponent } from '../../shared/components/round-tile';
import { SkeletonComponent } from '../../shared/components/skeleton';
import { StatePanelComponent } from '../../shared/components/state-panel';
import { DECISION_COLOURS, ROUND_STATUS_COLOURS } from '../../shared/theme/palette';

export { DECISION_COLOURS } from '../../shared/theme/palette';

/** Rounds shown per step ("Show more"). */
const ROUND_BATCH = 24;

/** Stacked confirm/reject/abstain bars, one per round, from the rows given (normally the origin's view). */
export function votesChart(rows: VotingRow[], max = 20): ChartConfiguration {
  const shown = rows.slice(0, max).reverse();
  const labels = shown.map((r) => `${r.round.alertId.slice(0, 8)}… r${r.round.round}`);
  return {
    type: 'bar',
    data: {
      labels,
      datasets: [
        { label: 'Confirm', data: shown.map((r) => r.round.confirmCount), backgroundColor: DECISION_COLOURS.confirm, stack: 'v',
          maxBarThickness: 34 },
        { label: 'Reject', data: shown.map((r) => r.round.rejectCount), backgroundColor: DECISION_COLOURS.reject, stack: 'v',
          maxBarThickness: 34 },
        { label: 'Abstain', data: shown.map((r) => r.round.abstainCount), backgroundColor: DECISION_COLOURS.abstain, stack: 'v',
          maxBarThickness: 34 },
      ],
    },
    options: {
      plugins: { legend: { position: 'bottom' }, tooltip: { mode: 'index', intersect: false } },
      scales: { x: { stacked: true, grid: { display: false } },
                y: { stacked: true, beginAtZero: true, ticks: { precision: 0 }, title: { display: true, text: 'votes' } } },
    },
  };
}

@Component({
  selector: 'app-voting',
  imports: [MatButtonToggleModule, ChartComponent, KpiCardComponent, PageHeaderComponent, RoundTileComponent,
            SkeletonComponent, StatePanelComponent],
  templateUrl: './voting.html',
  styles: `
    .rounds { display: grid; gap: 14px; grid-template-columns: repeat(auto-fill, minmax(min(100%, 300px), 1fr)); }
    .rounds app-round-tile { animation: fs-rise var(--fs-medium) var(--fs-ease) both; }
    .more { align-self: flex-start; }
  `,
})
export class VotingPage {
  private readonly monitoring = inject(MonitoringService);
  protected readonly view = signal<'origin' | 'all'>('origin');
  protected readonly batch = ROUND_BATCH;
  protected readonly shown = signal(ROUND_BATCH);
  protected readonly waiting = computed(() => this.monitoring.states().every((s) => s.health === null));
  protected readonly allRows = computed(() => votingRows(this.monitoring.states()));
  protected readonly originRows = computed(() => this.allRows().filter((r) => r.round.computedBy === r.round.originNodeId));
  protected readonly rows = computed(() => (this.view() === 'origin' ? this.originRows() : this.allRows()));
  protected readonly visibleRows = computed(() => this.rows().slice(0, this.shown()));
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
                     backgroundColor: ROUND_STATUS_COLOURS, spacing: 2 }],
      },
      options: { cutout: '70%', plugins: { legend: { position: 'bottom' } } },
    };
  });

  /** Switching whose results are shown starts again from the first rounds. */
  protected setView(view: 'origin' | 'all'): void {
    this.view.set(view);
    this.shown.set(ROUND_BATCH);
  }
}
