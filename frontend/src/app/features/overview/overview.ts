import { Component, computed, inject } from '@angular/core';
import { DatePipe } from '@angular/common';
import { RouterLink } from '@angular/router';
import { ChartConfiguration } from 'chart.js';

import { CATEGORY_LABELS, SEVERITIES } from '../../core/models/alert.model';
import { ClockService } from '../../core/services/clock.service';
import { alertRows, nodeActivity, overviewMetrics, severityCounts, timelineSeries } from '../../core/services/derive';
import { MonitoringService } from '../../core/services/monitoring.service';
import { NodeDiscoveryService } from '../../core/services/node-discovery.service';
import { ChartComponent } from '../../shared/components/chart';
import { KpiCardComponent } from '../../shared/components/kpi-card';
import { SeverityBadgeComponent } from '../../shared/components/severity-badge';
import { StatePanelComponent } from '../../shared/components/state-panel';
import { StatusBadgeComponent } from '../../shared/components/status-badge';
import { AgoPipe } from '../../shared/pipes/ago.pipe';
import { DurationPipe, NaPipe } from '../../shared/pipes/na.pipe';

export const NODE_COLOURS = ['#2bc4d8', '#a78bfa', '#f1b44c', '#34c38f', '#f46a6a', '#50a5f1'];
export const SEVERITY_COLOURS: Record<string, string> = {
  info: '#8c9aad', low: '#50a5f1', medium: '#f1b44c', high: '#f46a6a', critical: '#ff4d8d',
};

@Component({
  selector: 'app-overview',
  imports: [RouterLink, DatePipe, ChartComponent, KpiCardComponent, SeverityBadgeComponent,
            StatePanelComponent, StatusBadgeComponent, AgoPipe, DurationPipe, NaPipe],
  templateUrl: './overview.html',
})
export class OverviewPage {
  private readonly monitoring = inject(MonitoringService);
  private readonly discovery = inject(NodeDiscoveryService);
  protected readonly clock = inject(ClockService);
  protected readonly categories = CATEGORY_LABELS;

  protected readonly states = this.monitoring.states;
  protected readonly waiting = computed(() => this.states().every((s) => s.health === null));
  protected readonly metrics = computed(() => overviewMetrics(this.states()));
  protected readonly recentAlerts = computed(() => alertRows(this.states()).slice(0, 8));
  protected readonly activity = computed(() => nodeActivity(this.states()));
  private readonly severities = computed(() => severityCounts(this.states()));
  private readonly timeline = computed(() => timelineSeries(this.states(), this.discovery.settings().timelineHours,
                                                            this.clock.now()));
  protected readonly hasTimeline = computed(() => this.timeline().perNode.length > 0);

  protected readonly availabilityChart = computed<ChartConfiguration>(() => {
    const m = this.metrics();
    return {
      type: 'doughnut',
      data: {
        labels: ['Online', 'Offline / not reached'],
        datasets: [{ data: [m.onlineNodes.length, m.offlineNodes.length], backgroundColor: ['#34c38f', '#f46a6a'],
                     borderWidth: 0 }],
      },
      options: { cutout: '68%', plugins: { legend: { position: 'bottom' } } },
    };
  });

  protected readonly severityChart = computed<ChartConfiguration | null>(() => {
    const counts = this.severities();
    if (!counts) return null;
    return {
      type: 'bar',
      data: {
        labels: [...SEVERITIES],
        datasets: [{ label: 'Alerts', data: SEVERITIES.map((s) => counts[s]),
                     backgroundColor: SEVERITIES.map((s) => SEVERITY_COLOURS[s]) }],
      },
      options: { plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } },
    };
  });

  protected readonly timelineChart = computed<ChartConfiguration>(() => {
    const series = this.timeline();
    return {
      type: 'bar',
      data: {
        labels: series.labels,
        datasets: series.perNode.map((node, i) => ({
          label: node.nodeId, data: node.counts, backgroundColor: NODE_COLOURS[i % NODE_COLOURS.length], stack: 'events',
        })),
      },
      options: {
        plugins: { legend: { position: 'bottom' }, tooltip: { mode: 'index', intersect: false } },
        scales: { x: { stacked: true, title: { display: true, text: 'hour (UTC)' } },
                  y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } },
      },
    };
  });

  protected readonly votingChart = computed<ChartConfiguration>(() => {
    const m = this.metrics();
    return {
      type: 'bar',
      data: {
        labels: ['Provisional', 'Quorum reached', 'Final', 'Insufficient participation'],
        datasets: [{
          label: 'Rounds',
          data: [m.roundStatuses.provisional, m.roundStatuses.quorum_reached, m.roundStatuses.final,
                 m.roundStatuses.insufficient_participation],
          backgroundColor: ['#f1b44c', '#a78bfa', '#34c38f', '#8c9aad'],
        }],
      },
      options: { indexAxis: 'y', plugins: { legend: { display: false } },
                 scales: { x: { beginAtZero: true, ticks: { precision: 0 } } } },
    };
  });
}
