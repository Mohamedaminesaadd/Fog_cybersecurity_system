import { Component, input } from '@angular/core';

/** Loading, empty and error states, with an explanation rather than a blank area. */
@Component({
  selector: 'app-state-panel',
  template: `<div class="state" [class]="'state state-' + kind()" [attr.role]="kind() === 'error' ? 'alert' : 'status'">
    @if (kind() === 'loading') { <div class="spinner" aria-hidden="true"></div> }
    <div class="title">{{ title() }}</div>
    @if (message()) { <div class="message">{{ message() }}</div> }
  </div>`,
  styles: `
    .state { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 6px;
             padding: 28px 16px; border: 1px dashed var(--fs-border); border-radius: 10px;
             color: var(--fs-text-muted); text-align: center; }
    .title { font-weight: 600; color: var(--fs-text); }
    .message { font-size: 13px; max-width: 560px; }
    .state-error { border-color: var(--fs-bad); }
    .state-error .title { color: var(--fs-bad); }
    .spinner { width: 22px; height: 22px; border-radius: 50%; border: 3px solid var(--fs-border);
               border-top-color: var(--fs-info); animation: spin 1s linear infinite; }
    @keyframes spin { to { transform: rotate(360deg); } }
  `,
})
export class StatePanelComponent {
  readonly kind = input<'loading' | 'empty' | 'error'>('empty');
  readonly title = input.required<string>();
  readonly message = input<string | null>(null);
}
