import { Component, computed, inject, input } from '@angular/core';
import { DatePipe, KeyValuePipe } from '@angular/common';
import { RouterLink } from '@angular/router';

import { ClockService } from '../../core/services/clock.service';
import { MonitoringService, isOnline } from '../../core/services/monitoring.service';
import { IconComponent } from '../../shared/components/icon';
import { StatePanelComponent } from '../../shared/components/state-panel';
import { StatusBadgeComponent } from '../../shared/components/status-badge';
import { AgoPipe } from '../../shared/pipes/ago.pipe';
import { DurationPipe, NaPipe } from '../../shared/pipes/na.pipe';

@Component({
  selector: 'app-node-detail',
  imports: [RouterLink, DatePipe, KeyValuePipe, IconComponent, StatePanelComponent, StatusBadgeComponent, AgoPipe,
            DurationPipe, NaPipe],
  templateUrl: './node-detail.html',
  styles: `
    .back { display: inline-flex; align-items: center; gap: 6px; align-self: flex-start; color: var(--fs-text-muted);
            font-weight: 600; }
    .back:hover { color: #fff; }
    .node-hero {
      --c: var(--fs-text-dim);
      position: relative; isolation: isolate; overflow: hidden; padding: 34px 32px;
      border-radius: var(--fs-radius-xl); border: 1px solid var(--fs-border);
      background: radial-gradient(90% 140% at 0% 0%, color-mix(in srgb, var(--c) 18%, transparent), transparent 60%),
                  radial-gradient(60% 120% at 100% 100%, rgba(229, 9, 20, 0.18), transparent 70%), var(--fs-surface);
      animation: fs-rise var(--fs-slow) var(--fs-ease) both;
    }
    .node-hero.online { --c: var(--fs-ok); }
    .node-hero.offline { --c: var(--fs-red); }
    .numeral { position: absolute; z-index: -1; right: 12px; bottom: -60px; font-size: 240px; font-weight: 900;
               line-height: 1; letter-spacing: -0.06em; color: transparent;
               -webkit-text-stroke: 2px rgba(255, 255, 255, 0.07); pointer-events: none; }
    .hero-text { display: flex; flex-direction: column; gap: 12px; }
    h1 { margin: 0; display: flex; align-items: center; gap: 16px; flex-wrap: wrap;
         font-size: clamp(34px, 4.4vw, 56px); font-weight: 900; letter-spacing: -0.04em; line-height: 1; }
    .lede { margin: 0; color: var(--fs-text-muted); font-size: 15px; }
    .quick { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 6px; }
    .quick div { display: flex; flex-direction: column; gap: 2px; padding: 10px 16px; border-radius: 12px; min-width: 130px;
                 background: rgba(255, 255, 255, 0.05); border: 1px solid var(--fs-border); backdrop-filter: blur(6px); }
    .quick span { font-size: 11px; color: var(--fs-text-muted); text-transform: uppercase; letter-spacing: 0.08em; font-weight: 600; }
    .quick b { font-size: 18px; font-variant-numeric: tabular-nums; }
    .counters dd { font-variant-numeric: tabular-nums; }
    .outbox { margin: 14px 0 0; }
    @media (max-width: 640px) { .node-hero { padding: 24px 18px; } .numeral { font-size: 150px; bottom: -36px; } }
  `,
})
export class NodeDetailPage {
  /** Route parameter (component input binding). */
  readonly id = input.required<string>();
  private readonly monitoring = inject(MonitoringService);
  protected readonly clock = inject(ClockService);
  protected readonly state = computed(() => this.monitoring.state(this.id()));
  protected readonly online = computed(() => { const s = this.state(); return s ? isOnline(s) : false; });
  protected readonly health = computed(() => this.state()?.health?.data ?? null);
  protected readonly status = computed(() => this.state()?.status?.data ?? null);
  protected readonly peers = computed(() => this.state()?.peers?.data ?? []);
  /** The node's position in the configuration, as a large numeral. */
  protected readonly numeral = computed(() => {
    const index = this.monitoring.states().findIndex((s) => s.node.id === this.id());
    return String(index + 1).padStart(2, '0');
  });
}
