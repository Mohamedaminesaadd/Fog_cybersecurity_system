import { Component, computed, inject } from '@angular/core';

import { MonitoringService } from '../../core/services/monitoring.service';
import { NodeCardComponent } from '../../shared/components/node-card';
import { PageHeaderComponent } from '../../shared/components/page-header';
import { StatePanelComponent } from '../../shared/components/state-panel';
import { nodeCard } from '../../shared/insights';

export { nodeCard } from '../../shared/insights';
export type { NodeCard } from '../../shared/insights';

@Component({
  selector: 'app-nodes',
  imports: [NodeCardComponent, PageHeaderComponent, StatePanelComponent],
  template: `
    <div class="page">
      <app-page-header eyebrow="Fog nodes" icon="nodes" title="Fog nodes"
        subtitle="Every node is queried directly at its WireGuard address. A node that does not answer is shown offline; the others are not affected.">
        <div class="summary">
          <span class="chip"><span class="dot ok"></span>{{ online() }} online</span>
          <span class="chip"><span class="dot bad"></span>{{ offline() }} offline</span>
          <span class="chip">{{ cards().length }} configured</span>
        </div>
      </app-page-header>
      <div class="grid grid-3">
        @for (card of cards(); track card.state.node.id; let i = $index) {
          <app-node-card class="reveal" [style.--i]="i" [card]="card" variant="full" [rank]="i + 1" />
        } @empty {
          <app-state-panel title="No node configured" />
        }
      </div>
    </div>
  `,
  styles: `
    .summary { display: flex; gap: 8px; flex-wrap: wrap; }
    .dot { width: 7px; height: 7px; border-radius: 50%; }
    .dot.ok { background: var(--fs-ok); }
    .dot.bad { background: var(--fs-red); }
  `,
})
export class NodesPage {
  private readonly monitoring = inject(MonitoringService);
  protected readonly cards = computed(() => this.monitoring.states().map(nodeCard));
  protected readonly online = computed(() => this.cards().filter((c) => c.online).length);
  protected readonly offline = computed(() => this.cards().filter((c) => c.checked && !c.online).length);
}
