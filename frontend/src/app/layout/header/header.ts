import { Component, computed, inject, input, output } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { MatSelectModule } from '@angular/material/select';
import { MatTooltipModule } from '@angular/material/tooltip';

import { ClockService } from '../../core/services/clock.service';
import { MonitoringService, REFRESH_CHOICES, isOnline } from '../../core/services/monitoring.service';
import { NodeDiscoveryService } from '../../core/services/node-discovery.service';
import { IconComponent } from '../../shared/components/icon';
import { StatusBadgeComponent } from '../../shared/components/status-badge';
import { AgoPipe } from '../../shared/pipes/ago.pipe';

@Component({
  selector: 'app-header',
  imports: [MatButtonModule, MatSelectModule, MatTooltipModule, IconComponent, StatusBadgeComponent, AgoPipe],
  template: `
    <button mat-icon-button class="menu" type="button" (click)="menu.emit()" aria-label="Toggle navigation">
      <app-icon name="menu" />
    </button>
    <h1>{{ title() }}</h1>
    <div class="nodes" aria-label="Node availability">
      @for (state of monitoring.states(); track state.node.id) {
        <app-status-badge [label]="state.node.id"
          [status]="state.health === null ? 'unknown' : online(state) ? 'online' : 'offline'"
          [title]="state.health?.error ?? (state.node.baseUrl + ' — ' + (online(state) ? 'online' : 'waiting'))" />
      }
    </div>
    <div class="spacer"></div>
    <span class="updated" aria-live="polite">
      Updated {{ monitoring.lastUpdate() | ago: clock.now() }}
    </span>
    <mat-form-field appearance="outline" subscriptSizing="dynamic" class="interval">
      <mat-select [value]="monitoring.intervalSeconds()" (valueChange)="monitoring.setInterval($event)"
                  aria-label="Refresh interval">
        @for (seconds of choices; track seconds) {
          <mat-option [value]="seconds">Every {{ seconds < 60 ? seconds + ' s' : seconds / 60 + ' min' }}</mat-option>
        }
      </mat-select>
    </mat-form-field>
    <button mat-stroked-button type="button" (click)="monitoring.refresh()" matTooltip="Query every node now">
      <app-icon name="refresh" [size]="18" /> Refresh
    </button>
    @if (discovery.configError(); as error) { <div class="config-error" role="alert">{{ error }}</div> }
  `,
  styles: `
    :host { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; padding: 10px 24px;
            background: var(--fs-surface); border-bottom: 1px solid var(--fs-border); min-height: 56px; }
    h1 { font-size: 18px; font-weight: 600; margin: 0 8px 0 0; }
    .nodes { display: flex; gap: 6px; flex-wrap: wrap; }
    .spacer { flex: 1; }
    .updated { color: var(--fs-text-muted); font-size: 12px; }
    .interval { width: 140px; }
    .menu { display: none; }
    .config-error { flex-basis: 100%; color: var(--fs-warn); font-size: 12px; }
    @media (max-width: 960px) { .menu { display: inline-flex; } :host { padding: 10px 12px; } }
  `,
})
export class HeaderComponent {
  readonly title = input('');
  readonly menu = output<void>();
  protected readonly monitoring = inject(MonitoringService);
  protected readonly discovery = inject(NodeDiscoveryService);
  protected readonly clock = inject(ClockService);
  protected readonly choices = REFRESH_CHOICES;
  protected readonly online = isOnline;
  protected readonly anyOnline = computed(() => this.monitoring.states().some(isOnline));
}
