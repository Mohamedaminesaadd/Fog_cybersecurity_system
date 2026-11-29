import { Component, computed, inject } from '@angular/core';
import { RouterLink } from '@angular/router';

import { collectorState } from '../../core/models/node.model';
import { ClockService } from '../../core/services/clock.service';
import { MonitoringService, NodeState, isOnline } from '../../core/services/monitoring.service';
import { StatePanelComponent } from '../../shared/components/state-panel';
import { StatusBadgeComponent } from '../../shared/components/status-badge';
import { AgoPipe } from '../../shared/pipes/ago.pipe';
import { NaPipe } from '../../shared/pipes/na.pipe';

export interface NodeCard {
  state: NodeState;
  online: boolean;
  checked: boolean;
  name: string | null;
  suricata: string | null;
  zeek: string | null;
  events: number | null;
  alerts: number | null;
  peers: { nodeId: string; status: string; lastSeen: Date | null }[];
  problems: string[];
}

export function nodeCard(state: NodeState): NodeCard {
  const online = isOnline(state);
  const health = online ? state.health!.data! : null;
  const status = online && state.status?.ok ? state.status.data! : null;
  return {
    state,
    online,
    checked: state.health !== null,
    name: health?.nodeName ?? null,
    suricata: status ? collectorState(status, 'suricata')?.state ?? null : null,
    zeek: status ? collectorState(status, 'zeek')?.state ?? null : null,
    events: status?.storage['events'] ?? null,
    alerts: status?.storage['alerts'] ?? null,
    peers: online && state.peers?.ok
      ? state.peers.data!.filter((p) => !p.isSelf).map((p) => ({ nodeId: p.nodeId, status: p.status, lastSeen: p.lastSeen }))
      : [],
    problems: health?.problems ?? [],
  };
}

@Component({
  selector: 'app-nodes',
  imports: [RouterLink, StatePanelComponent, StatusBadgeComponent, AgoPipe, NaPipe],
  template: `
    <div class="page">
      <p class="muted intro">Every node is queried directly at its WireGuard address. A node that does not answer
        is shown offline; the others are not affected.</p>
      <div class="grid grid-3">
        @for (card of cards(); track card.state.node.id) {
          <article class="panel node" [class.offline]="card.checked && !card.online">
            <header>
              <div>
                <h2>{{ card.state.node.id }}</h2>
                <div class="muted">{{ card.name ?? 'name: N/A' }}</div>
              </div>
              <app-status-badge [label]="!card.checked ? 'checking…' : card.online ? 'online' : 'offline'"
                [status]="!card.checked ? 'unknown' : card.online ? 'online' : 'offline'" />
            </header>
            <dl>
              <dt>VPN IP</dt><dd class="mono">{{ card.state.node.host }}</dd>
              <dt>API port</dt><dd class="mono">{{ card.state.node.port }}</dd>
              <dt>Last answer</dt><dd>{{ card.state.lastSuccess | ago: clock.now() }}</dd>
              <dt>Suricata collector</dt><dd><app-status-badge [label]="card.suricata" /></dd>
              <dt>Zeek collector</dt><dd><app-status-badge [label]="card.zeek" /></dd>
              <dt>Events</dt><dd>{{ card.events | na }}</dd>
              <dt>Alerts</dt><dd>{{ card.alerts | na }}</dd>
            </dl>
            <div class="peers">
              <div class="label">Peer connectivity (this node's view)</div>
              @for (peer of card.peers; track peer.nodeId) {
                <div class="peer"><span>{{ peer.nodeId }}</span>
                  <app-status-badge [label]="peer.status" />
                  <span class="muted">{{ peer.lastSeen | ago: clock.now() }}</span></div>
              } @empty { <div class="muted">N/A</div> }
            </div>
            @if (card.state.health?.error; as error) { <div class="error" role="alert">{{ error }}</div> }
            @for (problem of card.problems; track problem) { <div class="problem">{{ problem }}</div> }
            <a [routerLink]="['/nodes', card.state.node.id]" class="details">Details →</a>
          </article>
        } @empty {
          <app-state-panel title="No node configured" />
        }
      </div>
    </div>
  `,
  styles: `
    .intro { margin: 0; }
    .node header { display: flex; justify-content: space-between; align-items: flex-start; gap: 8px; }
    .node h2 { margin: 0; font-size: 18px; }
    .node.offline { border-color: rgba(244, 106, 106, 0.5); }
    dl { display: grid; grid-template-columns: auto 1fr; gap: 6px 12px; margin: 14px 0; }
    dt { color: var(--fs-text-muted); }
    dd { margin: 0; }
    .peers { border-top: 1px solid var(--fs-border); padding-top: 10px; }
    .label { font-size: 12px; color: var(--fs-text-muted); margin-bottom: 6px; }
    .peer { display: flex; gap: 10px; align-items: center; padding: 2px 0; }
    .error { margin-top: 10px; color: var(--fs-bad); font-size: 12px; }
    .problem { margin-top: 8px; color: var(--fs-warn); font-size: 12px; }
    .details { display: inline-block; margin-top: 12px; }
  `,
})
export class NodesPage {
  private readonly monitoring = inject(MonitoringService);
  protected readonly clock = inject(ClockService);
  protected readonly cards = computed(() => this.monitoring.states().map(nodeCard));
}
