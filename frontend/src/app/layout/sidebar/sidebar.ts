import { Component } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';

import { IconComponent } from '../../shared/components/icon';

export const NAVIGATION = [
  { path: '/overview', label: 'Overview', icon: 'overview' },
  { path: '/nodes', label: 'Fog nodes', icon: 'nodes' },
  { path: '/events', label: 'Security events', icon: 'events' },
  { path: '/alerts', label: 'Security alerts', icon: 'alerts' },
  { path: '/voting', label: 'Collaborative voting', icon: 'voting' },
  { path: '/health', label: 'System health', icon: 'health' },
] as const;

@Component({
  selector: 'app-sidebar',
  imports: [RouterLink, RouterLinkActive, IconComponent],
  template: `
    <div class="brand">
      <app-icon name="shield" [size]="26" />
      <div><div class="name">FogShield</div><div class="tag">Collaborative fog monitoring</div></div>
    </div>
    <nav aria-label="Main">
      @for (item of navigation; track item.path) {
        <a [routerLink]="item.path" routerLinkActive="active" [routerLinkActiveOptions]="{ exact: false }">
          <app-icon [name]="item.icon" /><span>{{ item.label }}</span>
        </a>
      }
    </nav>
    <div class="footer">Read-only monitoring client. Each node is queried directly; nothing here detects or votes.</div>
  `,
  styles: `
    :host { display: flex; flex-direction: column; height: 100%; width: 240px; background: var(--fs-surface);
            border-right: 1px solid var(--fs-border); }
    .brand { display: flex; align-items: center; gap: 10px; padding: 18px 16px; color: var(--fs-accent);
             border-bottom: 1px solid var(--fs-border); }
    .name { font-weight: 700; font-size: 17px; color: var(--fs-text); letter-spacing: 0.02em; }
    .tag { font-size: 11px; color: var(--fs-text-muted); }
    nav { display: flex; flex-direction: column; padding: 10px 8px; gap: 2px; }
    a { display: flex; align-items: center; gap: 12px; padding: 9px 12px; border-radius: 8px;
        color: var(--fs-text-muted); text-decoration: none; font-weight: 500; }
    a:hover { background: var(--fs-surface-2); color: var(--fs-text); }
    a.active { background: rgba(43, 196, 216, 0.12); color: var(--fs-accent); }
    .footer { margin-top: auto; padding: 14px 16px; font-size: 11px; color: var(--fs-text-muted);
              border-top: 1px solid var(--fs-border); }
  `,
})
export class SidebarComponent {
  protected readonly navigation = NAVIGATION;
}
