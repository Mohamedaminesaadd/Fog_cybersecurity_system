import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

/*
 * Icons drawn from the Lucide icon set (https://lucide.dev, ISC licence): 24×24 grid,
 * round 2 px strokes. Each icon is reduced to a single SVG path, so no markup is
 * injected and no icon font, package or network request is needed. When joining
 * shapes, start each one with an absolute "M": a relative "m" would move from the
 * end of the previous shape.
 */
const circle = (cx: number, cy: number, r: number) =>
  `M${cx - r} ${cy}a${r} ${r} 0 1 0 ${2 * r} 0a${r} ${r} 0 1 0 ${-2 * r} 0`;
const ellipse = (cx: number, cy: number, rx: number, ry: number) =>
  `M${cx - rx} ${cy}a${rx} ${ry} 0 1 0 ${2 * rx} 0a${rx} ${ry} 0 1 0 ${-2 * rx} 0`;
const rect = (x: number, y: number, w: number, h: number, r: number) =>
  `M${x + r} ${y}h${w - 2 * r}a${r} ${r} 0 0 1 ${r} ${r}v${h - 2 * r}a${r} ${r} 0 0 1 ${-r} ${r}`
  + `h${2 * r - w}a${r} ${r} 0 0 1 ${-r} ${-r}v${2 * r - h}a${r} ${r} 0 0 1 ${r} ${-r}z`;
const line = (x1: number, y1: number, x2: number, y2: number) => `M${x1} ${y1}L${x2} ${y2}`;
const poly = (points: string, close = false) => {
  const n = points.trim().split(/\s+/);
  let d = `M${n[0]} ${n[1]}`;
  for (let i = 2; i < n.length; i += 2) d += `L${n[i]} ${n[i + 1]}`;
  return close ? `${d}z` : d;
};

const SHIELD = 'M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72'
  + 'a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z';

export const ICONS: Record<string, string> = {
  // navigation
  overview: rect(3, 3, 7, 9, 1) + rect(14, 3, 7, 5, 1) + rect(14, 12, 7, 9, 1) + rect(3, 16, 7, 5, 1),
  nodes: rect(2, 2, 20, 8, 2) + rect(2, 14, 20, 8, 2) + line(6, 6, 6.01, 6) + line(6, 18, 6.01, 18),
  events: poly('22 12 18 12 15 21 9 3 6 12 2 12'),
  alerts: `${SHIELD}M12 8v4M12 16h.01`,
  voting: 'm9 12 2 2 4-4M5 7c0-1.1.9-2 2-2h10a2 2 0 0 1 2 2v12H5V7ZM22 19H2',
  health: 'M19 14c1.49-1.46 3-3.21 3-5.5A5.5 5.5 0 0 0 16.5 3c-1.76 0-3 .5-4.5 2-1.5-1.5-2.74-2-4.5-2A5.5 5.5 0 0 0 2 8.5'
    + 'c0 2.3 1.5 4.05 3 5.5l7 7ZM3.22 12H9.5l.5-1 2 4.5 2-7 1.5 3.5h5.27',
  // actions
  refresh: 'M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8M21 3v5h-5M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16'
    + 'M8 16H3v5',
  close: 'M18 6 6 18M6 6l12 12',
  menu: line(4, 6, 20, 6) + line(4, 12, 20, 12) + line(4, 18, 20, 18),
  'chevron-right': 'm9 18 6-6-6-6',
  'chevron-left': 'm15 18-6-6 6-6',
  'arrow-right': 'M5 12h14m-7-7 7 7-7 7',
  'arrow-left': 'm12 19-7-7 7-7M19 12H5',
  filter: poly('22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3', true),
  table: `M12 3v18${rect(3, 3, 18, 18, 2)}M3 9h18M3 15h18`,
  timeline: `M12 3v6${circle(12, 12, 3)}M12 15v6`,
  // status
  shield: SHIELD,
  'shield-check': `${SHIELD}M9 12l2 2 4-4`,
  info: `${circle(12, 12, 10)}M12 16v-4M12 8h.01`,
  'alert-triangle': 'm21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3M12 9v4M12 17h.01',
  'check-circle': `${circle(12, 12, 10)}M9 12l2 2 4-4`,
  'x-circle': `${circle(12, 12, 10)}M15 9l-6 6M9 9l6 6`,
  clock: circle(12, 12, 10) + poly('12 6 12 12 16 14'),
  history: 'M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8M3 3v5h5M12 7v5l4 2',
  // domain
  database: `${ellipse(12, 5, 9, 3)}M3 5v14a9 3 0 0 0 18 0V5M3 12a9 3 0 0 0 18 0`,
  network: rect(16, 16, 6, 6, 1) + rect(2, 16, 6, 6, 1) + rect(9, 2, 6, 6, 1) + 'M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3M12 12V8',
  radar: 'M19.07 4.93A10 10 0 0 0 6.99 3.34M4 6h.01M2.29 9.62A10 10 0 1 0 21.31 8.35M16.24 7.76A6 6 0 1 0 8.23 16.67'
    + `M12 18h.01M17.99 11.66A6 6 0 0 1 15.77 16.67${circle(12, 12, 2)}M13.41 10.59l5.66-5.66`,
  radio: `M4.9 19.1C1 15.2 1 8.8 4.9 4.9M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5${circle(12, 12, 2)}M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5`
    + 'M19.1 4.9C23 8.8 23 15.1 19.1 19',
  globe: `${circle(12, 12, 10)}M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20M2 12h20`,
  users: `M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2${circle(9, 7, 4)}M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75`,
  zap: poly('13 2 3 14 12 14 11 22 21 10 12 10 13 2', true),
  gauge: 'm12 14 4-4M3.34 19a10 10 0 1 1 17.32 0',
  layers: 'm12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83Z'
    + 'M22 17.65l-9.17 4.16a2 2 0 0 1-1.66 0L2 17.65M22 12.65l-9.17 4.16a2 2 0 0 1-1.66 0L2 12.65',
  inbox: poly('22 12 16 12 14 15 10 15 8 12 2 12')
    + 'M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z',
  timer: line(10, 2, 14, 2) + line(12, 14, 15, 11) + circle(12, 14, 8),
  'cloud-fog': 'M4 14.899A7 7 0 1 1 15.71 8h1.79a4.5 4.5 0 0 1 2.5 8.242M16 17H7M17 21H9',
  'bar-chart': 'M3 3v16a2 2 0 0 0 2 2h16M18 17V9M13 17V5M8 17v-3',
  eye: `M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0${circle(12, 12, 3)}`,
};

/** An inline SVG icon; decorative (aria-hidden): give the surrounding control its accessible name. */
@Component({
  selector: 'app-icon',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<svg viewBox="0 0 24 24" [attr.width]="size()" [attr.height]="size()" aria-hidden="true" focusable="false"
    fill="none" stroke="currentColor" [attr.stroke-width]="stroke()" stroke-linecap="round" stroke-linejoin="round">
    <path [attr.d]="path()" /></svg>`,
  styles: ':host { display: inline-flex; line-height: 0; flex: none; }',
})
export class IconComponent {
  readonly name = input.required<string>();
  readonly size = input(20);
  readonly stroke = input(2);
  protected readonly path = computed(() => ICONS[this.name()] ?? ICONS['shield']);
}
