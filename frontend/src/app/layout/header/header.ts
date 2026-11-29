import { ChangeDetectionStrategy, Component, DestroyRef, afterNextRender, computed, inject, input, output, signal } from '@angular/core';
import { MatSelectModule } from '@angular/material/select';
import { MatTooltipModule } from '@angular/material/tooltip';
import { RouterLink, RouterLinkActive } from '@angular/router';

import { ClockService } from '../../core/services/clock.service';
import { MonitoringService, NodeState, REFRESH_CHOICES, isOnline } from '../../core/services/monitoring.service';
import { IconComponent } from '../../shared/components/icon';
import { LogoComponent } from '../../shared/components/logo';
import { AgoPipe } from '../../shared/pipes/ago.pipe';
import { NAVIGATION } from '../navigation';

/** "Every 15 s", "Every 5 min". */
export function intervalLabel(seconds: number): string {
  return `Every ${seconds < 60 ? `${seconds} s` : `${seconds / 60} min`}`;
}

/**
 * The top bar: brand, the six pages, each node's availability, and the refresh
 * controls. Transparent over the page top, it turns solid (and blurred) on scroll.
 */
@Component({
  selector: 'app-header',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatSelectModule, MatTooltipModule, RouterLink, RouterLinkActive, IconComponent, LogoComponent, AgoPipe],
  template: `
    <div class="bar" [class.solid]="scrolled()">
      <button type="button" class="icon-btn menu" (click)="menu.emit()" aria-label="Open navigation"
              [attr.aria-expanded]="menuOpen()"><app-icon name="menu" /></button>
      <a routerLink="/overview" class="brand" aria-label="FogShield overview"><app-logo class="collapsible" /></a>

      <nav class="links" aria-label="Main">
        @for (item of navigation; track item.path) {
          <a [routerLink]="item.path" routerLinkActive="active" ariaCurrentWhenActive="page">{{ item.label }}</a>
        }
      </nav>

      <div class="spacer"></div>

      <div class="cluster" aria-label="Node availability">
        @for (state of monitoring.states(); track state.node.id) {
          <a class="node-pill" [class]="'node-pill ' + availability(state)" [routerLink]="['/nodes', state.node.id]"
             [matTooltip]="describe(state)" [attr.aria-label]="state.node.id + ': ' + availability(state)">
            <span class="dot"></span><span class="id">{{ state.node.id }}</span>
          </a>
        }
      </div>

      <div class="live" [class.idle]="!anyOnline()" aria-live="polite">
        <span class="live-dot" aria-hidden="true"></span>
        <span class="live-word">Live</span>
        <span class="updated">Updated {{ monitoring.lastUpdate() | ago: clock.now() }}</span>
      </div>

      <mat-form-field appearance="outline" subscriptSizing="dynamic" class="interval fs-compact">
        <mat-select [value]="monitoring.intervalSeconds()" (valueChange)="monitoring.setInterval($event)"
                    aria-label="Refresh interval">
          @for (seconds of choices; track seconds) { <mat-option [value]="seconds">{{ label(seconds) }}</mat-option> }
        </mat-select>
      </mat-form-field>

      <button type="button" class="btn btn-quiet btn-sm refresh" (click)="monitoring.refresh()"
              matTooltip="Query every node now">
        <app-icon name="refresh" [size]="16" [class.spinning]="busy()" /><span class="refresh-word">Refresh</span>
      </button>
    </div>
  `,
  styleUrl: './header.scss',
})
export class HeaderComponent {
  readonly menuOpen = input(false);
  readonly menu = output<void>();
  protected readonly monitoring = inject(MonitoringService);
  protected readonly clock = inject(ClockService);
  protected readonly navigation = NAVIGATION;
  protected readonly choices = REFRESH_CHOICES;
  protected readonly label = intervalLabel;
  protected readonly scrolled = signal(false);
  protected readonly anyOnline = computed(() => this.monitoring.states().some(isOnline));
  protected readonly busy = computed(() => this.monitoring.states().some((s) => s.inFlight));

  constructor() {
    // A passive listener that only updates a signal when the state flips: scrolling
    // does not trigger change detection.
    const destroyRef = inject(DestroyRef);
    afterNextRender(() => {
      const update = () => this.scrolled.set(window.scrollY > 8);
      window.addEventListener('scroll', update, { passive: true });
      update();
      destroyRef.onDestroy(() => window.removeEventListener('scroll', update));
    });
  }

  protected availability(state: NodeState): 'online' | 'offline' | 'unknown' {
    return state.health === null ? 'unknown' : isOnline(state) ? 'online' : 'offline';
  }

  protected describe(state: NodeState): string {
    return state.health?.error ?? `${state.node.baseUrl} — ${isOnline(state) ? 'online' : 'waiting'}`;
  }
}
