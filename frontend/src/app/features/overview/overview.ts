import { Component, computed, inject } from '@angular/core';
import { toObservable, toSignal } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { Chart, ChartConfiguration } from 'chart.js';
import { debounceTime, exhaustMap, map } from 'rxjs';

import { SEVERITIES } from '../../core/models/alert.model';
import { EventFilter, SecurityEvent } from '../../core/models/event.model';
import { ClockService } from '../../core/services/clock.service';
import { alertRows, nodeActivity, overviewMetrics, severityCounts, timelineSeries, votingRows } from '../../core/services/derive';
import { MonitoringService } from '../../core/services/monitoring.service';
import { NodeDiscoveryService } from '../../core/services/node-discovery.service';
import { AlertTileComponent } from '../../shared/components/alert-tile';
import { ChartComponent } from '../../shared/components/chart';
import { ContentRowComponent } from '../../shared/components/content-row';
import { EventTileComponent } from '../../shared/components/event-tile';
import { FogMeshComponent } from '../../shared/components/fog-mesh';
import { IconComponent } from '../../shared/components/icon';
import { KpiCardComponent } from '../../shared/components/kpi-card';
import { NodeCardComponent } from '../../shared/components/node-card';
import { RoundTileComponent } from '../../shared/components/round-tile';
import { SkeletonComponent } from '../../shared/components/skeleton';
import { StatePanelComponent } from '../../shared/components/state-panel';
import { StatusBadgeComponent } from '../../shared/components/status-badge';
import { clusterSummary, nodeCard } from '../../shared/insights';
import { AgoPipe } from '../../shared/pipes/ago.pipe';
import { DurationPipe, NaPipe } from '../../shared/pipes/na.pipe';
import {
  AVAILABILITY_COLOURS, NODE_COLOURS, ROUND_STATUS_COLOURS, SEVERITY_COLOURS, verticalFade,
} from '../../shared/theme/palette';

export { NODE_COLOURS, SEVERITY_COLOURS } from '../../shared/theme/palette';

/** How many tiles each catalogue row shows. */
const ROW_SIZE = 12;
/** The newest events of each online node (one bounded GET /events per node after each polling round). */
const RECENT_EVENTS: EventFilter = {
  source: null, eventType: null, protocol: null, sourceIp: null, destinationIp: null, since: null, until: null,
  limit: ROW_SIZE,
};

@Component({
  selector: 'app-overview',
  imports: [RouterLink, AlertTileComponent, ChartComponent, ContentRowComponent, EventTileComponent, FogMeshComponent,
            IconComponent, KpiCardComponent, NodeCardComponent, RoundTileComponent, SkeletonComponent,
            StatePanelComponent, StatusBadgeComponent, AgoPipe, DurationPipe, NaPipe],
  templateUrl: './overview.html',
  styleUrl: './overview.scss',
})
export class OverviewPage {
  private readonly monitoring = inject(MonitoringService);
  private readonly discovery = inject(NodeDiscoveryService);
  protected readonly clock = inject(ClockService);

  protected readonly states = this.monitoring.states;
  protected readonly waiting = computed(() => this.states().every((s) => s.health === null));
  protected readonly metrics = computed(() => overviewMetrics(this.states()));
  protected readonly summary = computed(() => clusterSummary(this.states()));
  protected readonly nodeCards = computed(() => this.states().map(nodeCard));
  protected readonly alerts = computed(() => alertRows(this.states()));
  protected readonly latestAlerts = computed(() => this.alerts().slice(0, ROW_SIZE));
  protected readonly urgentAlerts = computed(() => this.alerts()
    .filter((row) => row.alert.severity === 'critical' || row.alert.severity === 'high').slice(0, ROW_SIZE));
  /** Each round once, as its origin node computed it. */
  protected readonly verdicts = computed(() => votingRows(this.states())
    .filter((row) => row.round.computedBy === row.round.originNodeId).slice(0, ROW_SIZE));
  protected readonly activity = computed(() => nodeActivity(this.states()));
  protected readonly openRounds = computed(() =>
    this.metrics().roundStatuses.provisional + this.metrics().roundStatuses.quorum_reached);

  /** Newest events across the online nodes; null until the first answer. */
  protected readonly recentEvents = toSignal<SecurityEvent[] | null, null>(
    toObservable(this.monitoring.lastUpdate).pipe(
      debounceTime(800), // the nodes answer a polling round one by one: query once per round
      exhaustMap(() => this.monitoring.fetchEvents(this.monitoring.onlineStates().map((s) => s.node), RECENT_EVENTS)),
      map((answers) => answers.flatMap((a) => a.result.data?.events ?? [])
        .sort((a, b) => b.timestamp.getTime() - a.timestamp.getTime()).slice(0, ROW_SIZE)),
    ),
    { initialValue: null },
  );

  /** Newest event or alert the nodes returned. */
  protected readonly lastActivity = computed(() => {
    const times = [this.summary().lastAlert, this.recentEvents()?.[0]?.timestamp ?? null]
      .filter((t): t is Date => t !== null).map((t) => t.getTime());
    return times.length ? new Date(Math.max(...times)) : null;
  });
  protected readonly networkHealth = computed(() => {
    const links = this.summary().peerLinks;
    return links && links.total ? Math.round((links.up / links.total) * 100) : null;
  });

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
        datasets: [{ data: [m.onlineNodes.length, m.offlineNodes.length],
                     backgroundColor: [AVAILABILITY_COLOURS.online, AVAILABILITY_COLOURS.offline], spacing: 2 }],
      },
      options: { cutout: '72%', plugins: { legend: { position: 'bottom' } } },
    };
  });

  protected readonly severityChart = computed<ChartConfiguration | null>(() => {
    const counts = this.severities();
    if (!counts) return null;
    return {
      type: 'bar',
      data: {
        labels: [...SEVERITIES],
        datasets: [{ label: 'Alerts', data: SEVERITIES.map((s) => counts[s]), maxBarThickness: 44,
                     backgroundColor: SEVERITIES.map((s) => SEVERITY_COLOURS[s]) }],
      },
      options: {
        plugins: { legend: { display: false } },
        scales: { x: { grid: { display: false } }, y: { beginAtZero: true, ticks: { precision: 0 } } },
      },
    };
  });

  protected readonly timelineChart = computed<ChartConfiguration>(() => {
    const series = this.timeline();
    const ids = this.states().map((s) => s.node.id);
    return {
      type: 'line',
      data: {
        labels: series.labels,
        datasets: series.perNode.map((node, i) => {
          const colour = NODE_COLOURS[Math.max(0, ids.indexOf(node.nodeId)) % NODE_COLOURS.length];
          return {
            label: node.nodeId, data: node.counts, borderColor: colour, backgroundColor: verticalFade(colour, 0.5, 0.03),
            pointHoverBackgroundColor: colour, fill: i === 0 ? 'origin' : '-1', tension: 0.35,
          };
        }),
      },
      options: {
        interaction: { mode: 'index', intersect: false },
        plugins: {
          legend: {
            position: 'bottom',
            // Solid legend dots (the area fill is a gradient).
            labels: { generateLabels: (chart) => Chart.defaults.plugins.legend.labels.generateLabels(chart)
              .map((item) => ({ ...item, fillStyle: item.strokeStyle })) },
          },
        },
        scales: { x: { stacked: true, grid: { display: false }, title: { display: true, text: 'hour (UTC)' } },
                  y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } },
      },
    };
  });

  protected readonly votingChart = computed<ChartConfiguration>(() => {
    const s = this.metrics().roundStatuses;
    return {
      type: 'doughnut',
      data: {
        labels: ['Provisional', 'Quorum reached', 'Final', 'Insufficient participation'],
        datasets: [{ data: [s.provisional, s.quorum_reached, s.final, s.insufficient_participation],
                     backgroundColor: ROUND_STATUS_COLOURS, spacing: 2 }],
      },
      options: { cutout: '72%', plugins: { legend: { position: 'bottom' } } },
    };
  });
}
