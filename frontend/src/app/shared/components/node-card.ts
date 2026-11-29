import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { RouterLink } from '@angular/router';

import { ClockService } from '../../core/services/clock.service';
import { NodeCard } from '../insights';
import { AgoPipe } from '../pipes/ago.pipe';
import { DurationPipe, NaPipe } from '../pipes/na.pipe';
import { IconComponent } from './icon';
import { StatusBadgeComponent } from './status-badge';

/**
 * A fog node as a card: identity, availability, collectors and counters. The "tile"
 * variant (Overview) links as a whole to the node's page; the "full" variant (Nodes)
 * adds the peers as this node sees them, problems and the API details.
 */
@Component({
  selector: 'app-node-card',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [RouterLink, AgoPipe, DurationPipe, NaPipe, IconComponent, StatusBadgeComponent],
  template: `
    @let c = card();
    <article class="node tile" [class.interactive]="variant() === 'tile'" [class.offline]="c.checked && !c.online"
             [class.online]="c.online">
      @if (variant() === 'full') { <span class="rank" aria-hidden="true">{{ rankLabel() }}</span> }
      @if (variant() === 'tile') {
        <a class="stretched" [routerLink]="['/nodes', c.state.node.id]" [attr.aria-label]="'Open ' + c.state.node.id"></a>
      }
      <header>
        <span class="glyph"><app-icon name="nodes" [size]="20" /></span>
        <div class="ident">
          <h3>{{ c.state.node.id }}</h3>
          <div class="name">{{ c.name ?? 'name: N/A' }}</div>
        </div>
        <app-status-badge [label]="!c.checked ? 'checking…' : c.online ? 'online' : 'offline'"
          [status]="!c.checked ? 'unknown' : c.online ? 'online' : 'offline'" [pulse]="true" />
      </header>

      <dl class="facts">
        <div><dt>VPN IP</dt><dd class="mono">{{ c.state.node.host }}</dd></div>
        @if (variant() === 'full') { <div><dt>API port</dt><dd class="mono">{{ c.state.node.port }}</dd></div> }
        <div><dt>Last answer</dt><dd>{{ c.state.lastSuccess | ago: clock.now() }}</dd></div>
        @if (variant() === 'full') {
          <div><dt>Uptime</dt><dd>{{ c.uptimeSeconds | duration }}</dd></div>
          <div><dt>Response time</dt><dd>{{ c.latencyMs | na: ' ms' }}</dd></div>
        }
      </dl>

      <div class="collectors">
        <div class="collector"><span class="cl"><app-icon name="radar" [size]="15" /> Suricata collector</span>
          <app-status-badge [label]="c.suricata" /></div>
        <div class="collector"><span class="cl"><app-icon name="radio" [size]="15" /> Zeek collector</span>
          <app-status-badge [label]="c.zeek" /></div>
      </div>

      <dl class="counters">
        <div><dt>Events</dt><dd>{{ c.events | na }}</dd></div>
        <div><dt>Alerts</dt><dd>{{ c.alerts | na }}</dd></div>
        <div><dt>Peers</dt><dd>{{ c.peersTotal === null ? 'N/A' : c.peersOnline + '/' + c.peersTotal }}</dd></div>
      </dl>

      @if (variant() === 'full') {
        <div class="peers">
          <div class="label">Peer connectivity (this node's view)</div>
          @for (peer of c.peers; track peer.nodeId) {
            <div class="peer"><span class="mono">{{ peer.nodeId }}</span>
              <app-status-badge [label]="peer.status" />
              <span class="muted">{{ peer.lastSeen | ago: clock.now() }}</span></div>
          } @empty { <div class="muted">N/A</div> }
        </div>
      }
      @if (c.state.health?.error; as error) { <div class="error" role="alert">{{ error }}</div> }
      @if (variant() === 'full') {
        @for (problem of c.problems; track problem) { <div class="problem">{{ problem }}</div> }
        <a [routerLink]="['/nodes', c.state.node.id]" class="details">Details <app-icon name="arrow-right" [size]="15" /></a>
      } @else if (c.problems.length) {
        <div class="problem">{{ c.problems.length }} problem{{ c.problems.length > 1 ? 's' : '' }} reported</div>
      }
    </article>
  `,
  styleUrl: './node-card.scss',
})
export class NodeCardComponent {
  readonly card = input.required<NodeCard>();
  readonly variant = input<'tile' | 'full'>('tile');
  /** Position in the configuration, shown as a large numeral. */
  readonly rank = input(1);
  protected readonly clock = inject(ClockService);
  protected readonly rankLabel = computed(() => String(this.rank()).padStart(2, '0'));
}
