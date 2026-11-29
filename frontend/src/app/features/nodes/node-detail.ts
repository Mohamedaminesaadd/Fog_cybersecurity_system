import { Component, computed, inject, input } from '@angular/core';
import { DatePipe, KeyValuePipe } from '@angular/common';
import { RouterLink } from '@angular/router';

import { ClockService } from '../../core/services/clock.service';
import { MonitoringService, isOnline } from '../../core/services/monitoring.service';
import { StatePanelComponent } from '../../shared/components/state-panel';
import { StatusBadgeComponent } from '../../shared/components/status-badge';
import { AgoPipe } from '../../shared/pipes/ago.pipe';
import { DurationPipe, NaPipe } from '../../shared/pipes/na.pipe';

@Component({
  selector: 'app-node-detail',
  imports: [RouterLink, DatePipe, KeyValuePipe, StatePanelComponent, StatusBadgeComponent, AgoPipe, DurationPipe, NaPipe],
  templateUrl: './node-detail.html',
  styles: `
    dl { display: grid; grid-template-columns: auto 1fr; gap: 6px 14px; margin: 0; }
    dt { color: var(--fs-text-muted); }
    dd { margin: 0; }
    .stale { color: var(--fs-warn); font-size: 12px; }
  `,
})
export class NodeDetailPage {
  /** Route parameter (component input binding). */
  readonly id = input.required<string>();
  private readonly monitoring = inject(MonitoringService);
  protected readonly clock = inject(ClockService);
  protected readonly state = computed(() => this.monitoring.state(this.id()));
  protected readonly online = computed(() => { const s = this.state(); return s ? isOnline(s) : false; });
  protected readonly health = computed(() => this.state()?.health?.data ?? null);
  protected readonly status = computed(() => this.state()?.status?.data ?? null);
  protected readonly peers = computed(() => this.state()?.peers?.data ?? []);
}
