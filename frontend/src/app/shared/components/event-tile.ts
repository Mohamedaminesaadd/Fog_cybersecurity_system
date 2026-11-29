import { ChangeDetectionStrategy, Component, inject, input } from '@angular/core';

import { SecurityEvent } from '../../core/models/event.model';
import { ClockService } from '../../core/services/clock.service';
import { AgoPipe } from '../pipes/ago.pipe';
import { NaPipe } from '../pipes/na.pipe';
import { SeverityBadgeComponent } from './severity-badge';

/** A normalised security event as a compact card (the raw sensor record stays on its node). */
@Component({
  selector: 'app-event-tile',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [AgoPipe, NaPipe, SeverityBadgeComponent],
  template: `
    @let e = event();
    <article class="event tile">
      <header>
        <span class="source" [class]="'source src-' + e.source">{{ e.source }}</span>
        <span class="when">{{ e.timestamp | ago: clock.now() }}</span>
      </header>
      <h4 [title]="e.eventType">{{ e.eventType }}</h4>
      <div class="flow mono">{{ e.sourceIp | na }}{{ e.sourcePort ? ':' + e.sourcePort : '' }}
        → {{ e.destinationIp | na }}{{ e.destinationPort ? ':' + e.destinationPort : '' }}</div>
      <footer>
        <span class="chip">{{ e.nodeId }}</span>
        <span class="proto">{{ e.protocol | na }}</span>
        @if (e.severity) { <app-severity-badge [severity]="e.severity" /> }
      </footer>
    </article>
  `,
  styles: `
    :host { display: block; min-width: 0; }
    .event { height: 100%; display: flex; flex-direction: column; gap: 8px; padding: 14px; }
    header { display: flex; justify-content: space-between; align-items: center; }
    .source { font-size: 11px; font-weight: 750; text-transform: uppercase; letter-spacing: 0.1em; }
    .when { font-size: 12px; color: var(--fs-text-muted); }
    h4 { margin: 0; font-size: 15px; font-weight: 700; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .flow { color: var(--fs-text-muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    footer { display: flex; align-items: center; gap: 8px; margin-top: auto; }
    .proto { font-size: 12px; color: var(--fs-text-muted); text-transform: uppercase; margin-right: auto; }
  `,
})
export class EventTileComponent {
  readonly event = input.required<SecurityEvent>();
  protected readonly clock = inject(ClockService);
}
