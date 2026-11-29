import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

/** Shimmering placeholders shaped like the content that is loading (decorative: pair it with a status text). */
@Component({
  selector: 'app-skeleton',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { 'aria-hidden': 'true', '[class]': "'skeleton-' + variant()" },
  template: `
    @for (i of items(); track i) {
      <div class="skeleton block" [style.animation-delay.ms]="i * 90"
           [style.width]="variant() === 'lines' ? widths[i % widths.length] : null"></div>
    }
  `,
  styles: `
    :host { display: grid; gap: 14px; }
    :host(.skeleton-kpis) { grid-template-columns: repeat(auto-fit, minmax(min(100%, 168px), 1fr)); }
    :host(.skeleton-kpis) .block { height: 128px; border-radius: 12px; }
    :host(.skeleton-tiles) { grid-auto-flow: column; grid-auto-columns: minmax(260px, 1fr); overflow: hidden; }
    :host(.skeleton-tiles) .block { height: 190px; }
    :host(.skeleton-lines) { gap: 10px; }
    :host(.skeleton-lines) .block { height: 14px; border-radius: 6px; }
    :host(.skeleton-rows) .block { height: 56px; }
  `,
})
export class SkeletonComponent {
  readonly variant = input<'kpis' | 'tiles' | 'lines' | 'rows'>('lines');
  readonly count = input(3);
  protected readonly items = computed(() => Array.from({ length: this.count() }, (_, i) => i));
  protected readonly widths = ['92%', '74%', '86%', '58%'];
}
