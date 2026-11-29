import { ChangeDetectionStrategy, Component, ElementRef, input, signal, viewChild } from '@angular/core';
import { RouterLink } from '@angular/router';

import { IconComponent } from './icon';
import { StatePanelComponent } from './state-panel';

/**
 * A titled, horizontally scrolling row of cards (a catalogue row). Arrows appear on
 * hover when the row overflows; touch screens scroll it natively, with snapping.
 */
@Component({
  selector: 'app-content-row',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [IconComponent, RouterLink, StatePanelComponent],
  template: `
    <div class="head">
      <div>
        <h3 class="title">
          @if (icon(); as name) { <app-icon [name]="name" [size]="18" /> }
          {{ title() }}
          @if (count() !== null) { <span class="count">{{ count() }}</span> }
        </h3>
        @if (note()) { <p class="note">{{ note() }}</p> }
      </div>
      @if (link(); as target) {
        <a class="section-link" [routerLink]="target">{{ linkLabel() }} <app-icon name="chevron-right" [size]="16" /></a>
      }
    </div>
    @if (emptyTitle(); as title) {
      <app-state-panel [kind]="loading() ? 'loading' : 'empty'" [title]="title" [message]="emptyMessage()" />
    } @else {
    <div class="viewport" (mouseenter)="measure()">
      <button type="button" class="arrow prev" [class.shown]="canBack()" (click)="scroll(-1)"
              aria-label="Scroll left" tabindex="-1"><app-icon name="chevron-left" [size]="30" /></button>
      <div class="track" #track (scroll)="measure()" [style.--tile-min]="tileMin()" [style.--tile-max]="tileMax()">
        <ng-content />
      </div>
      <button type="button" class="arrow next" [class.shown]="canForward()" (click)="scroll(1)"
              aria-label="Scroll right" tabindex="-1"><app-icon name="chevron-right" [size]="30" /></button>
    </div>
    }
  `,
  styles: `
    :host { display: flex; flex-direction: column; gap: 10px; min-width: 0; }
    .head { display: flex; align-items: flex-end; justify-content: space-between; gap: 12px; }
    .title { margin: 0; font-size: 17px; font-weight: 700; display: flex; align-items: center; gap: 9px; }
    .title app-icon { color: var(--fs-text-muted); }
    .note { margin: 2px 0 0; font-size: 12.5px; color: var(--fs-text-muted); }
    .viewport { position: relative; }
    .track {
      display: grid; grid-auto-flow: column; gap: 12px;
      grid-auto-columns: minmax(var(--tile-min, 280px), var(--tile-max, 340px));
      overflow-x: auto; overscroll-behavior-x: contain; scroll-snap-type: x proximity; scrollbar-width: none;
      // Bleeds into the right gutter so the next card peeks in from the screen edge.
      padding: 14px var(--fs-page-x) 22px 4px; margin: -14px calc(-1 * var(--fs-page-x)) -22px -4px;
      scroll-padding-left: 4px;
    }
    .track::-webkit-scrollbar { display: none; }
    .track > ::ng-deep * { scroll-snap-align: start; min-width: 0; }
    .arrow {
      position: absolute; top: 0; bottom: 8px; z-index: 5; width: 44px; display: grid; place-items: center;
      border: 0; color: #fff; cursor: pointer; opacity: 0; pointer-events: none;
      transition: opacity var(--fs-medium), background-color var(--fs-fast);
    }
    .prev { left: calc(-1 * var(--fs-page-x)); width: var(--fs-page-x); min-width: 36px;
            background: linear-gradient(90deg, rgba(8, 9, 13, 0.92), rgba(8, 9, 13, 0)); }
    .next { right: calc(-1 * var(--fs-page-x)); width: var(--fs-page-x); min-width: 36px;
            background: linear-gradient(270deg, rgba(8, 9, 13, 0.92), rgba(8, 9, 13, 0)); }
    .viewport:hover .arrow.shown { opacity: 1; pointer-events: auto; }
    .arrow:hover app-icon { transform: scale(1.2); }
    .arrow app-icon { transition: transform var(--fs-fast) var(--fs-ease); }
    @media (hover: none) { .arrow { display: none; } }
  `,
})
export class ContentRowComponent {
  readonly title = input.required<string>();
  readonly note = input<string | null>(null);
  readonly icon = input<string | null>(null);
  readonly count = input<number | null>(null);
  readonly link = input<string | null>(null);
  readonly linkLabel = input('See all');
  /** Card width bounds (CSS lengths); a max of "1fr" lets few cards fill the row. */
  readonly tileMin = input('280px');
  readonly tileMax = input('340px');
  /** When set, the row shows this empty (or, with `loading`, loading) state instead of its cards. */
  readonly emptyTitle = input<string | null>(null);
  readonly emptyMessage = input<string | null>(null);
  readonly loading = input(false);

  private readonly track = viewChild<ElementRef<HTMLElement>>('track');
  protected readonly canBack = signal(false);
  protected readonly canForward = signal(false);

  protected measure(): void {
    const el = this.track()?.nativeElement;
    if (!el) return;
    this.canBack.set(el.scrollLeft > 4);
    this.canForward.set(el.scrollLeft + el.clientWidth < el.scrollWidth - 4);
  }

  protected scroll(direction: 1 | -1): void {
    const el = this.track()?.nativeElement;
    el?.scrollBy?.({ left: direction * el.clientWidth * 0.85, behavior: 'smooth' });
  }
}
