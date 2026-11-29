import { Component, input } from '@angular/core';

import { Tone } from './status-badge';

/** A key figure: label, value (N/A when the backend does not provide it), and a short note. */
@Component({
  selector: 'app-kpi-card',
  template: `<div class="kpi" [class]="'kpi tone-' + tone()">
    <div class="label">{{ label() }}</div>
    <div class="value">{{ value() === null || value() === undefined ? 'N/A' : value() }}</div>
    @if (note()) { <div class="note">{{ note() }}</div> }
  </div>`,
  styles: `
    .kpi { background: var(--fs-surface); border: 1px solid var(--fs-border); border-radius: 10px;
           padding: 14px 16px; min-height: 96px; border-top: 3px solid var(--fs-border); }
    .label { color: var(--fs-text-muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; }
    .value { font-size: 28px; font-weight: 600; margin-top: 6px; font-variant-numeric: tabular-nums; }
    .note { color: var(--fs-text-muted); font-size: 12px; margin-top: 4px; }
    .tone-ok { border-top-color: var(--fs-ok); }
    .tone-warn { border-top-color: var(--fs-warn); }
    .tone-bad { border-top-color: var(--fs-bad); }
    .tone-info { border-top-color: var(--fs-info); }
  `,
})
export class KpiCardComponent {
  readonly label = input.required<string>();
  readonly value = input<string | number | null | undefined>();
  readonly note = input<string | null>(null);
  readonly tone = input<Tone>('neutral');
}
