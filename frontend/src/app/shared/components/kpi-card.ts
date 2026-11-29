import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

import { IconComponent } from './icon';
import { Tone } from './status-badge';

/**
 * A key figure: label, value (N/A when the backend does not provide it), a short note,
 * and optionally an icon and a meter (a share between 0 and 1, e.g. nodes online).
 */
@Component({
  selector: 'app-kpi-card',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [IconComponent],
  template: `<div class="kpi" [class]="'kpi tone-' + tone()">
    <div class="top">
      <div class="label">{{ label() }}</div>
      @if (icon(); as name) { <span class="icon"><app-icon [name]="name" [size]="18" /></span> }
    </div>
    <div class="value">{{ shown() }}</div>
    @if (note()) { <div class="note">{{ note() }}</div> }
    @if (meterPercent() !== null) {
      <div class="meter" role="presentation"><span [style.width.%]="meterPercent()"></span></div>
    }
  </div>`,
  styles: `
    :host { display: block; min-width: 0; }
    .kpi {
      --tone: var(--fs-text-dim);
      position: relative; height: 100%; min-height: 128px; padding: 16px 18px 18px;
      display: flex; flex-direction: column; gap: 4px; overflow: hidden;
      border-radius: 12px; border: 1px solid var(--fs-border);
      background: radial-gradient(140% 120% at 100% 0%, color-mix(in srgb, var(--tone) 16%, transparent) 0, transparent 55%),
                  var(--fs-card);
      transition: transform var(--fs-medium) var(--fs-ease), box-shadow var(--fs-medium) var(--fs-ease),
                  border-color var(--fs-medium);
    }
    .kpi:hover { transform: translateY(-3px); box-shadow: var(--fs-shadow-lift);
                 border-color: color-mix(in srgb, var(--tone) 40%, transparent); }
    .top { display: flex; justify-content: space-between; align-items: flex-start; gap: 8px; }
    .label { color: var(--fs-text-muted); font-size: 13px; font-weight: 600; line-height: 1.3; }
    .icon { display: inline-flex; padding: 7px; border-radius: 10px; color: var(--tone);
            background: color-mix(in srgb, var(--tone) 14%, transparent); }
    .value { font-size: 34px; font-weight: 750; line-height: 1.1; letter-spacing: -0.03em;
             font-variant-numeric: tabular-nums; margin-top: 2px; }
    .note { color: var(--fs-text-muted); font-size: 12px; line-height: 1.4; overflow: hidden;
            display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 2; }
    .meter { margin-top: auto; color: var(--tone); }
    .tone-ok { --tone: var(--fs-ok); }
    .tone-warn { --tone: var(--fs-warn); }
    .tone-bad { --tone: var(--fs-red); }
    .tone-info { --tone: var(--fs-blue); }
  `,
})
export class KpiCardComponent {
  readonly label = input.required<string>();
  readonly value = input<string | number | null | undefined>();
  readonly note = input<string | null>(null);
  readonly tone = input<Tone>('neutral');
  readonly icon = input<string | null>(null);
  /** Share in [0, 1] drawn as a meter; null for none. */
  readonly meter = input<number | null>(null);
  protected readonly shown = computed(() => {
    const value = this.value();
    return value === null || value === undefined ? 'N/A' : value;
  });
  protected readonly meterPercent = computed(() => {
    const share = this.meter();
    return share === null || !Number.isFinite(share) ? null : Math.round(Math.min(1, Math.max(0, share)) * 100);
  });
}
