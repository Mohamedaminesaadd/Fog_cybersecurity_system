import { A11yModule } from '@angular/cdk/a11y';
import { DOCUMENT } from '@angular/common';
import { ChangeDetectionStrategy, Component, DestroyRef, inject, input, output } from '@angular/core';

import { IconComponent } from './icon';

/**
 * A details panel sliding in from the right over a blurred backdrop. Focus is kept
 * inside while it is open and given back afterwards; Escape or the backdrop closes it.
 * The parent decides when it exists (render it with @if).
 */
@Component({
  selector: 'app-side-panel',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [A11yModule, IconComponent],
  host: { '(document:keydown.escape)': 'closed.emit()' },
  template: `
    <div class="backdrop" (click)="closed.emit()" aria-hidden="true"></div>
    <aside class="sheet" role="dialog" aria-modal="true" [attr.aria-label]="label()"
           cdkTrapFocus [cdkTrapFocusAutoCapture]="true">
      <button type="button" class="close" (click)="closed.emit()" [attr.aria-label]="'Close ' + label().toLowerCase()">
        <app-icon name="close" /></button>
      <ng-content />
    </aside>
  `,
  styles: `
    // overflow: hidden keeps the sliding sheet from widening the layout viewport on phones.
    :host { position: fixed; inset: 0; z-index: 80; display: flex; justify-content: flex-end; overflow: hidden; }
    .backdrop { position: absolute; inset: 0; background: rgba(4, 5, 8, 0.62); backdrop-filter: blur(6px);
                animation: fs-fade var(--fs-medium) ease both; }
    .sheet {
      position: relative; width: min(560px, 100vw); height: 100%; overflow-y: auto; overscroll-behavior: contain;
      background: var(--fs-surface); border-left: 1px solid var(--fs-border-strong);
      box-shadow: -30px 0 60px rgba(0, 0, 0, 0.55);
      animation: fs-slide-in var(--fs-medium) var(--fs-ease) both;
    }
    .close {
      position: absolute; top: 14px; right: 14px; z-index: 3; width: 38px; height: 38px; display: grid; place-items: center;
      border-radius: 50%; border: 0; cursor: pointer; color: #fff; background: rgba(8, 9, 13, 0.7);
      transition: background-color var(--fs-fast), transform var(--fs-fast);
    }
    .close:hover { background: rgba(255, 255, 255, 0.16); transform: rotate(90deg); }
  `,
})
export class SidePanelComponent {
  readonly label = input('Details');
  readonly closed = output<void>();

  constructor() {
    // Keep the page behind still while the panel is open.
    const body = inject(DOCUMENT).body;
    const previous = body.style.overflow;
    body.style.overflow = 'hidden';
    inject(DestroyRef).onDestroy(() => (body.style.overflow = previous));
  }
}
