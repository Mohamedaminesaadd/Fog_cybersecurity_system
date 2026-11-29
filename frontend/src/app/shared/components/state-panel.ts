import { ChangeDetectionStrategy, Component, input } from '@angular/core';

import { IconComponent } from './icon';

/** Loading, empty and error states, with an explanation rather than a blank area. */
@Component({
  selector: 'app-state-panel',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [IconComponent],
  template: `<div class="state" [class]="'state state-' + kind()" [attr.role]="kind() === 'error' ? 'alert' : 'status'">
    @if (kind() === 'loading') {
      <div class="spinner" aria-hidden="true"></div>
    } @else {
      <span class="glyph" aria-hidden="true"><app-icon [name]="kind() === 'error' ? 'alert-triangle' : 'radar'" [size]="22" /></span>
    }
    <div class="title">{{ title() }}</div>
    @if (message()) { <div class="message">{{ message() }}</div> }
  </div>`,
  styles: `
    .state { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 8px;
             padding: 32px 18px; border-radius: 12px; text-align: center; color: var(--fs-text-muted);
             background: rgba(255, 255, 255, 0.02); border: 1px dashed var(--fs-border-strong);
             animation: fs-fade var(--fs-medium) ease both; }
    .glyph { display: inline-flex; padding: 10px; border-radius: 50%; background: rgba(255, 255, 255, 0.05);
             color: var(--fs-text-muted); }
    .title { font-weight: 650; color: var(--fs-text); }
    .message { font-size: 13px; max-width: 560px; }
    .state-error { border-color: rgba(255, 90, 96, 0.4); background: rgba(255, 90, 96, 0.04); }
    .state-error .title, .state-error .glyph { color: var(--fs-bad); }
    .spinner { width: 28px; height: 28px; border-radius: 50%; border: 3px solid rgba(255, 255, 255, 0.1);
               border-top-color: var(--fs-red); animation: fs-spin 0.9s linear infinite; }
  `,
})
export class StatePanelComponent {
  readonly kind = input<'loading' | 'empty' | 'error'>('empty');
  readonly title = input.required<string>();
  readonly message = input<string | null>(null);
}
