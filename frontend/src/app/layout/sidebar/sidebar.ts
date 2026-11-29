import { A11yModule } from '@angular/cdk/a11y';
import { ChangeDetectionStrategy, Component, inject, output } from '@angular/core';
import { MatSelectModule } from '@angular/material/select';
import { RouterLink, RouterLinkActive } from '@angular/router';

import { MonitoringService, REFRESH_CHOICES } from '../../core/services/monitoring.service';
import { IconComponent } from '../../shared/components/icon';
import { LogoComponent } from '../../shared/components/logo';
import { intervalLabel } from '../header/header';
import { NAVIGATION } from '../navigation';

export { NAVIGATION } from '../navigation';

/** Navigation drawer for narrow screens (the top bar shows the links on wide ones). */
@Component({
  selector: 'app-sidebar',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [A11yModule, MatSelectModule, RouterLink, RouterLinkActive, IconComponent, LogoComponent],
  host: { '(document:keydown.escape)': 'close.emit()' },
  template: `
    <div class="backdrop" (click)="close.emit()" aria-hidden="true"></div>
    <div class="drawer" role="dialog" aria-modal="true" aria-label="Navigation" cdkTrapFocus [cdkTrapFocusAutoCapture]="true">
      <div class="top">
        <app-logo />
        <button type="button" class="close" (click)="close.emit()" aria-label="Close navigation"><app-icon name="close" /></button>
      </div>
      <nav aria-label="Main">
        @for (item of navigation; track item.path; let i = $index) {
          <a [routerLink]="item.path" routerLinkActive="active" ariaCurrentWhenActive="page" (click)="close.emit()"
             [style.animation-delay.ms]="i * 40">
            <span class="glyph"><app-icon [name]="item.icon" /></span>
            <span class="text"><span class="label">{{ item.label }}</span><span class="desc">{{ item.description }}</span></span>
          </a>
        }
      </nav>
      <div class="controls">
        <div class="caption">Refresh</div>
        <mat-form-field appearance="outline" subscriptSizing="dynamic" class="fs-compact">
          <mat-select [value]="monitoring.intervalSeconds()" (valueChange)="monitoring.setInterval($event)"
                      aria-label="Refresh interval">
            @for (seconds of choices; track seconds) { <mat-option [value]="seconds">{{ label(seconds) }}</mat-option> }
          </mat-select>
        </mat-form-field>
        <button type="button" class="btn btn-quiet btn-sm" (click)="monitoring.refresh()">
          <app-icon name="refresh" [size]="16" /> Query every node now</button>
      </div>
    </div>
  `,
  styles: `
    :host { position: fixed; inset: 0; z-index: 90; overflow: hidden; }
    .backdrop { position: absolute; inset: 0; background: rgba(4, 5, 8, 0.6); backdrop-filter: blur(6px);
                animation: fs-fade var(--fs-medium) ease both; }
    .drawer {
      position: absolute; inset: 0 auto 0 0; width: min(320px, 88vw); display: flex; flex-direction: column; gap: 8px;
      padding: 18px 14px; overflow-y: auto; background: var(--fs-surface); border-right: 1px solid var(--fs-border-strong);
      box-shadow: 30px 0 60px rgba(0, 0, 0, 0.5); animation: slide var(--fs-medium) var(--fs-ease) both;
    }
    @keyframes slide { from { transform: translateX(-24px); opacity: 0; } to { transform: none; opacity: 1; } }
    .top { display: flex; align-items: center; justify-content: space-between; padding: 0 6px 14px;
           border-bottom: 1px solid var(--fs-border); margin-bottom: 6px; }
    .close { width: 38px; height: 38px; display: grid; place-items: center; border: 0; border-radius: 10px;
             cursor: pointer; color: #fff; background: rgba(255, 255, 255, 0.06); }
    nav { display: flex; flex-direction: column; gap: 4px; }
    nav a { display: flex; align-items: center; gap: 12px; padding: 10px; border-radius: 10px; color: var(--fs-text-soft);
            animation: fs-rise var(--fs-medium) var(--fs-ease) both; transition: background-color var(--fs-fast); }
    nav a:hover { background: var(--fs-hover); color: #fff; }
    nav a.active { background: rgba(229, 9, 20, 0.14); color: #fff; }
    nav a.active .glyph { background: var(--fs-red); color: #fff; }
    .glyph { display: grid; place-items: center; width: 38px; height: 38px; border-radius: 10px; flex: none;
             background: rgba(255, 255, 255, 0.06); color: var(--fs-text-muted); }
    .text { display: flex; flex-direction: column; min-width: 0; }
    .label { font-weight: 700; }
    .desc { font-size: 12px; color: var(--fs-text-muted); }
    .controls { margin-top: auto; display: grid; gap: 10px; padding: 14px 6px 4px; border-top: 1px solid var(--fs-border); }
    .caption { font-size: 11px; font-weight: 700; letter-spacing: 0.12em; text-transform: uppercase; color: var(--fs-text-muted); }
  `,
})
export class SidebarComponent {
  readonly close = output<void>();
  protected readonly monitoring = inject(MonitoringService);
  protected readonly navigation = NAVIGATION;
  protected readonly choices = REFRESH_CHOICES;
  protected readonly label = intervalLabel;
}
