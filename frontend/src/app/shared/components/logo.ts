import { ChangeDetectionStrategy, Component, input } from '@angular/core';

/**
 * The FogShield mark: a shield holding three fog nodes linked peer to peer (no hub,
 * as in the protocol), with the wordmark. Original artwork, solid colours only.
 */
@Component({
  selector: 'app-logo',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <svg class="mark" viewBox="0 0 32 32" [attr.width]="size()" [attr.height]="size()" aria-hidden="true" focusable="false">
      <path d="M16 2.2 4.4 6.8v8.4c0 7.2 4.9 12.7 11.6 14.6 6.7-1.9 11.6-7.4 11.6-14.6V6.8z" fill="#E50914" />
      <path d="M16 2.2 4.4 6.8v8.4c0 3.4 1.1 6.4 3 8.8L16 4.6z" fill="#ffffff" fill-opacity=".10" />
      <path d="M10.6 18.6 16 10.2l5.4 8.4z" fill="none" stroke="#ffffff" stroke-opacity=".6" stroke-width="1.4"
            stroke-linejoin="round" />
      <circle cx="16" cy="10.2" r="2.5" fill="#ffffff" />
      <circle cx="10.6" cy="18.6" r="2.5" fill="#ffffff" />
      <circle cx="21.4" cy="18.6" r="2.5" fill="#ffffff" />
    </svg>
    @if (wordmark()) {
      <span class="word"><span class="fog">Fog</span><span class="shield">Shield</span></span>
    }
  `,
  styles: `
    :host { display: inline-flex; align-items: center; gap: 10px; color: var(--fs-text); }
    .mark { flex: none; filter: drop-shadow(0 4px 14px rgba(229, 9, 20, 0.45)); }
    .word { font-size: 21px; font-weight: 800; letter-spacing: -0.03em; line-height: 1; }
    .shield { font-weight: 400; color: var(--fs-text-soft); }
    // In a crowded bar on small phones, only the mark remains.
    @media (max-width: 400px) { :host(.collapsible) .word { display: none; } }
  `,
})
export class LogoComponent {
  readonly size = input(30);
  readonly wordmark = input(true);
}
