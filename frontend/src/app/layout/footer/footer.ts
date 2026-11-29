import { ChangeDetectionStrategy, Component, inject } from '@angular/core';

import { NodeDiscoveryService } from '../../core/services/node-discovery.service';
import { LogoComponent } from '../../shared/components/logo';

/** What this client is (and is not), and where its node list comes from. */
@Component({
  selector: 'app-footer',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [LogoComponent],
  template: `
    <div class="inner">
      <app-logo [size]="22" />
      <p>Read-only monitoring client. Each node is queried directly; nothing here detects or votes.</p>
      <p class="meta">{{ discovery.nodes().length }} fog nodes from
        {{ discovery.source() === 'file' ? 'fogshield.config.json' : 'the built-in defaults' }} ·
        decentralised: no central server</p>
    </div>
  `,
  styles: `
    :host { display: block; border-top: 1px solid var(--fs-border); background: #060709; }
    .inner { max-width: var(--fs-max-width); margin: 0 auto; padding: 28px var(--fs-page-x) 36px;
             display: flex; align-items: center; gap: 10px 24px; flex-wrap: wrap; color: var(--fs-text-muted); font-size: 13px; }
    app-logo { opacity: 0.85; }
    p { margin: 0; }
    .meta { margin-left: auto; color: var(--fs-text-dim); font-size: 12px; }
    @media (max-width: 720px) { .meta { margin-left: 0; } }
  `,
})
export class FooterComponent {
  protected readonly discovery = inject(NodeDiscoveryService);
}
