import { ChangeDetectionStrategy, Component, input } from '@angular/core';

import { IconComponent } from './icon';

/** The title block of a page: eyebrow, title, description; projected content becomes its actions. */
@Component({
  selector: 'app-page-header',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [IconComponent],
  template: `
    <div class="glow" aria-hidden="true"></div>
    <div class="text">
      @if (eyebrow()) {
        <div class="eyebrow">@if (icon(); as name) { <app-icon [name]="name" [size]="15" /> } {{ eyebrow() }}</div>
      }
      <h1>{{ title() }}</h1>
      @if (subtitle()) { <p class="subtitle">{{ subtitle() }}</p> }
    </div>
    <div class="actions"><ng-content /></div>
  `,
  styles: `
    :host { position: relative; isolation: isolate; display: flex; align-items: flex-end; justify-content: space-between; gap: 20px;
            flex-wrap: wrap; padding-top: 12px; }
    .glow { position: absolute; z-index: -1; left: -10%; top: -140px; width: 60%; height: 320px; pointer-events: none;
            background: radial-gradient(closest-side, rgba(229, 9, 20, 0.16), transparent); filter: blur(10px); }
    .text { display: flex; flex-direction: column; gap: 8px; min-width: 0; max-width: 820px; }
    h1 { margin: 0; font-size: clamp(28px, 3.2vw, 40px); font-weight: 800; line-height: 1.08; letter-spacing: -0.035em; }
    .subtitle { margin: 0; color: var(--fs-text-muted); font-size: 15px; line-height: 1.55; }
    .actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .actions:empty { display: none; }
  `,
})
export class PageHeaderComponent {
  readonly eyebrow = input<string | null>(null);
  readonly icon = input<string | null>(null);
  readonly title = input.required<string>();
  readonly subtitle = input<string | null>(null);
}
