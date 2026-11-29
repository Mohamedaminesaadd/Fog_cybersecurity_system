import { Component, computed, input } from '@angular/core';

/** Inline SVG icons (no icon font or external request). */
const PATHS: Record<string, string> = {
  overview: 'M3 3h8v8H3zm10 0h8v5h-8zM3 13h8v8H3zm10-3h8v11h-8z',
  nodes: 'M4 4h16v6H4zm0 10h16v6H4zm3-7.5h2v1H7zm0 10h2v1H7z',
  events: 'M4 5h16v2H4zm0 6h16v2H4zm0 6h10v2H4z',
  alerts: 'M12 2 3 6v6c0 5 3.8 9.7 9 10 5.2-.3 9-5 9-10V6zm-1 6h2v6h-2zm0 8h2v2h-2z',
  voting: 'M4 4h16v16H4zm3 8 3 3 7-7-1.4-1.4L10 12.2 8.4 10.6z',
  health: 'M3 12h4l2-5 4 10 2-5h6v2h-4.6L13 20 9 10l-.6 2H3z',
  refresh: 'M17.7 6.3A8 8 0 1 0 20 12h-2a6 6 0 1 1-1.8-4.2L13 11h7V4z',
  close: 'M6.4 5 12 10.6 17.6 5 19 6.4 13.4 12l5.6 5.6-1.4 1.4-5.6-5.6L6.4 19 5 17.6 10.6 12 5 6.4z',
  menu: 'M3 6h18v2H3zm0 5h18v2H3zm0 5h18v2H3z',
  shield: 'M12 2 3 6v6c0 5 3.8 9.7 9 10 5.2-.3 9-5 9-10V6z',
};

@Component({
  selector: 'app-icon',
  template: `<svg viewBox="0 0 24 24" [attr.width]="size()" [attr.height]="size()" aria-hidden="true">
    <path [attr.d]="path()" fill="currentColor" /></svg>`,
  styles: ':host { display: inline-flex; line-height: 0; }',
})
export class IconComponent {
  readonly name = input.required<string>();
  readonly size = input(20);
  protected readonly path = computed(() => PATHS[this.name()] ?? PATHS['shield']);
}
