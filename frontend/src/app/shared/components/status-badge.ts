import { Component, computed, input } from '@angular/core';

export type Tone = 'ok' | 'warn' | 'bad' | 'neutral' | 'info';

/** Tone of a status word reported by the backend (or by the dashboard for availability). */
export function toneOf(value: string | null | undefined): Tone {
  switch (value) {
    case 'online': case 'ok': case 'running': case 'available': case 'confirmed': case 'final':
      return 'ok';
    case 'degraded': case 'restarting': case 'provisional': case 'quorum_reached': case 'voting': case 'inconclusive':
      return 'warn';
    case 'offline': case 'unavailable': case 'stopped': case 'insufficient': case 'insufficient_participation':
    case 'rejected':
      return 'bad';
    case 'disabled': case 'unknown': case 'not checked yet': case null: case undefined:
      return 'neutral';
    default:
      return 'info';
  }
}

/** A coloured dot and a label, e.g. "● online". */
@Component({
  selector: 'app-status-badge',
  template: `<span class="badge" [class]="'badge tone-' + tone()" [attr.title]="title() || null">
    <span class="dot"></span>{{ label() ?? 'N/A' }}</span>`,
  styleUrl: './badges.scss',
})
export class StatusBadgeComponent {
  readonly label = input<string | null | undefined>();
  readonly status = input<string | null | undefined>();
  readonly title = input<string | null>(null);
  protected readonly tone = computed(() => toneOf(this.status() ?? this.label()));
}
