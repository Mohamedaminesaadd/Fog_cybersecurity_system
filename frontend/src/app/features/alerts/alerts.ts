import { Component, computed, effect, inject, signal, viewChild } from '@angular/core';
import { DatePipe, JsonPipe, PercentPipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatPaginator, MatPaginatorModule } from '@angular/material/paginator';
import { MatSelectModule } from '@angular/material/select';
import { MatSort, MatSortModule } from '@angular/material/sort';
import { MatTableDataSource, MatTableModule } from '@angular/material/table';

import { Assessment, CATEGORY_LABELS, SEVERITIES, Severity } from '../../core/models/alert.model';
import { AlertRow, CollaborativeKind, alertRows, filterAlerts } from '../../core/services/derive';
import { MonitoringService, isOnline } from '../../core/services/monitoring.service';
import { NodeDiscoveryService } from '../../core/services/node-discovery.service';
import { IconComponent } from '../../shared/components/icon';
import { SeverityBadgeComponent } from '../../shared/components/severity-badge';
import { StatePanelComponent } from '../../shared/components/state-panel';
import { StatusBadgeComponent } from '../../shared/components/status-badge';
import { NaPipe, ShortIdPipe } from '../../shared/pipes/na.pipe';

export const ASSESSMENT_LABELS: Record<Assessment, string> = {
  observed_suspicious_activity: 'Observed suspicious activity',
  locally_detected_threat: 'Locally detected threat',
  collaboratively_confirmed_threat: 'Collaboratively confirmed threat',
};

export const STATUS_CHOICES: { value: CollaborativeKind; label: string }[] = [
  { value: 'confirmed', label: 'Collaboratively confirmed' },
  { value: 'rejected', label: 'Rejected by peers' },
  { value: 'inconclusive', label: 'Inconclusive' },
  { value: 'voting', label: 'Voting in progress' },
  { value: 'insufficient', label: 'Insufficient participation' },
  { value: 'not_voted', label: 'Not put to a vote' },
];

@Component({
  selector: 'app-alerts',
  imports: [DatePipe, JsonPipe, PercentPipe, FormsModule, MatButtonModule, MatPaginatorModule, MatSelectModule,
            MatSortModule, MatTableModule, IconComponent, SeverityBadgeComponent, StatePanelComponent,
            StatusBadgeComponent, NaPipe, ShortIdPipe],
  templateUrl: './alerts.html',
  styleUrl: './alerts.scss',
})
export class AlertsPage {
  private readonly monitoring = inject(MonitoringService);
  private readonly discovery = inject(NodeDiscoveryService);
  protected readonly limit = computed(() => this.discovery.settings().alertsLimit);
  protected readonly severities = [...SEVERITIES].reverse();
  protected readonly statusChoices = STATUS_CHOICES;
  protected readonly categories = CATEGORY_LABELS;
  protected readonly assessments = ASSESSMENT_LABELS;
  protected readonly nodeIds = computed(() => this.monitoring.states().map((s) => s.node.id));
  protected readonly columns = ['alertId', 'origin', 'category', 'sourceIp', 'destinationIp', 'severity', 'confidence',
                                'createdAt', 'assessment', 'collaborative'];

  protected readonly severityFilter = signal<Severity[]>([]);
  protected readonly nodeFilter = signal<string[]>([]);
  protected readonly statusFilter = signal<CollaborativeKind[]>([]);
  protected readonly selected = signal<AlertRow | null>(null);

  protected readonly rows = computed(() => alertRows(this.monitoring.states()));
  protected readonly filtered = computed(() => filterAlerts(this.rows(), {
    severities: this.severityFilter(), nodes: this.nodeFilter(), statuses: this.statusFilter(),
  }));
  protected readonly missing = computed(() => this.monitoring.states()
    .filter((s) => !isOnline(s) || !s.alerts?.ok)
    .map((s) => ({ nodeId: s.node.id, error: s.health?.ok ? s.alerts?.error ?? 'no answer yet' : s.health?.error ?? 'no answer yet' })));
  protected readonly waiting = computed(() => this.monitoring.states().every((s) => s.health === null));
  /** Rounds of the selected alert, as its origin node computed them. */
  protected readonly selectedRounds = computed(() => {
    const row = this.selected();
    if (!row) return [];
    const origin = this.monitoring.state(row.alert.originNodeId);
    return (origin?.rounds?.data ?? []).filter((r) => r.alertId === row.alert.alertId).sort((a, b) => a.round - b.round);
  });

  protected readonly dataSource = new MatTableDataSource<AlertRow>([]);
  private readonly paginator = viewChild(MatPaginator);
  private readonly sort = viewChild(MatSort);

  constructor() {
    this.dataSource.sortingDataAccessor = (row, column) => {
      switch (column) {
        case 'severity': return SEVERITIES.indexOf(row.alert.severity);
        case 'confidence': return row.alert.confidence;
        case 'createdAt': return row.alert.createdAt.getTime();
        case 'origin': return row.alert.originNodeId;
        default: return String((row.alert as unknown as Record<string, unknown>)[column] ?? '');
      }
    };
    effect(() => {
      this.dataSource.data = this.filtered();
      const paginator = this.paginator();
      const sort = this.sort();
      if (paginator) this.dataSource.paginator = paginator;
      if (sort) this.dataSource.sort = sort;
    });
  }

  protected categoryOf(row: AlertRow): string {
    return this.categories[row.alert.category];
  }

  protected assessmentOf(row: AlertRow): string {
    return this.assessments[row.alert.assessment];
  }

  select(row: AlertRow): void {
    this.selected.set(this.selected()?.alert.alertId === row.alert.alertId ? null : row);
  }
}
