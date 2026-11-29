import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { RouterLink } from '@angular/router';

import { AlertCategory, CATEGORY_LABELS } from '../../core/models/alert.model';
import { ClockService } from '../../core/services/clock.service';
import { AlertRow } from '../../core/services/derive';
import { AgoPipe } from '../pipes/ago.pipe';
import { NaPipe } from '../pipes/na.pipe';
import { IconComponent } from './icon';
import { SeverityBadgeComponent } from './severity-badge';
import { StatusBadgeComponent } from './status-badge';

export const CATEGORY_ICONS: Record<AlertCategory, string> = {
  repeated_connections: 'zap', suspicious_dns: 'globe', ids_signature: 'radar', traffic_anomaly: 'events', other: 'info',
};

/** An alert as a catalogue card: a severity-tinted "poster", then what, where and its collaborative status. */
@Component({
  selector: 'app-alert-tile',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [RouterLink, AgoPipe, NaPipe, IconComponent, SeverityBadgeComponent, StatusBadgeComponent],
  template: `
    @let a = row().alert;
    <article class="alert tile interactive" [class]="'alert tile interactive sev-' + a.severity">
      <a class="stretched" routerLink="/alerts" [queryParams]="{ alert: a.alertId }"
         [attr.aria-label]="'Open alert ' + a.title"></a>
      <div class="poster">
        <app-icon class="art" [name]="icon()" [size]="92" [stroke]="1.2" />
        <div class="poster-top"><app-severity-badge [severity]="a.severity" />
          <span class="when">{{ a.createdAt | ago: clock.now() }}</span></div>
        <div class="category">{{ categories[a.category] }}</div>
      </div>
      <div class="body">
        <h4 [title]="a.title">{{ a.title }}</h4>
        <div class="where"><span class="chip">{{ a.originNodeId }}</span>
          <span class="mono flow">{{ a.sourceIp | na }} → {{ a.destinationIp | na }}{{ a.destinationPort ? ':' + a.destinationPort : '' }}</span>
        </div>
        <app-status-badge [label]="row().collaborative.label" [status]="row().collaborative.kind" />
      </div>
    </article>
  `,
  styles: `
    :host { display: block; min-width: 0; }
    .alert { --sev: var(--fs-sev-info); height: 100%; display: flex; flex-direction: column; overflow: hidden; }
    .sev-low { --sev: var(--fs-sev-low); }
    .sev-medium { --sev: var(--fs-sev-medium); }
    .sev-high { --sev: var(--fs-sev-high); }
    .sev-critical { --sev: var(--fs-red); }
    .poster {
      position: relative; height: 118px; padding: 12px 14px; display: flex; flex-direction: column;
      justify-content: space-between; overflow: hidden;
      background: radial-gradient(120% 140% at 100% 100%, color-mix(in srgb, var(--sev) 55%, transparent) 0, transparent 60%),
                  linear-gradient(135deg, color-mix(in srgb, var(--sev) 22%, #101117) 0%, #101117 70%);
    }
    .art { position: absolute; right: -10px; bottom: -16px; color: color-mix(in srgb, var(--sev) 70%, white);
           opacity: 0.35; transition: transform var(--fs-slow) var(--fs-ease), opacity var(--fs-medium); }
    .alert:hover .art { transform: scale(1.1) rotate(-6deg); opacity: 0.55; }
    .poster-top { position: relative; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
    .when { font-size: 12px; color: rgba(255, 255, 255, 0.75); }
    .category { position: relative; font-size: 18px; font-weight: 800; letter-spacing: -0.02em;
                text-shadow: 0 2px 12px rgba(0, 0, 0, 0.6); }
    .body { display: flex; flex-direction: column; gap: 10px; padding: 12px 14px 14px; align-items: flex-start; }
    h4 { margin: 0; font-size: 14px; font-weight: 650; color: var(--fs-text); width: 100%;
         overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .where { display: flex; align-items: center; gap: 8px; min-width: 0; width: 100%; }
    .flow { color: var(--fs-text-muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  `,
})
export class AlertTileComponent {
  readonly row = input.required<AlertRow>();
  protected readonly clock = inject(ClockService);
  protected readonly categories = CATEGORY_LABELS;
  protected readonly icon = computed(() => CATEGORY_ICONS[this.row().alert.category] ?? 'alerts');
}
