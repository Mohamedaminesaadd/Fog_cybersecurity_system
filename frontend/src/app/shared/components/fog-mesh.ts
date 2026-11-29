import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

import { NodeState, isOnline } from '../../core/services/monitoring.service';
import { LinkState, connectivityMatrix, linkState } from '../insights';

interface MeshNode { id: string; host: string; x: number; y: number; status: 'online' | 'offline' | 'unknown'; }
interface MeshLink { key: string; x1: number; y1: number; x2: number; y2: number; state: LinkState; label: string; }

const WIDTH = 360;
const HEIGHT = 300;

/**
 * The fog nodes as a peer-to-peer mesh (there is no central server): each node is
 * coloured by whether it answers this browser, each link by what both ends report
 * about each other (GET /nodes). A link is "up" only when both see the other online.
 */
@Component({
  selector: 'app-fog-mesh',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="radar" aria-hidden="true"><div class="sweep"></div></div>
    <svg [attr.viewBox]="'0 0 ' + width + ' ' + height" role="img" [attr.aria-label]="summary()">
      <circle class="ring" [attr.cx]="width / 2" [attr.cy]="height / 2" r="132" />
      <circle class="ring" [attr.cx]="width / 2" [attr.cy]="height / 2" r="86" />
      <circle class="ring" [attr.cx]="width / 2" [attr.cy]="height / 2" r="40" />
      @for (link of links(); track link.key) {
        <svg:line [attr.class]="'link ' + link.state" [attr.x1]="link.x1" [attr.y1]="link.y1"
                  [attr.x2]="link.x2" [attr.y2]="link.y2"><svg:title>{{ link.label }}</svg:title></svg:line>
      }
      @for (node of nodes(); track node.id) {
        <svg:g [attr.class]="'node ' + node.status" [attr.transform]="'translate(' + node.x + ' ' + node.y + ')'">
          <svg:circle class="halo" r="30" />
          <svg:circle class="body" r="21" />
          <svg:circle class="core" r="6" />
          <svg:text class="id" y="44">{{ node.id }}</svg:text>
          <svg:text class="host" y="58">{{ node.host }}</svg:text>
        </svg:g>
      }
    </svg>
  `,
  styles: `
    :host { position: relative; display: block; width: 100%; max-width: 440px; aspect-ratio: 6 / 5; margin: 0 auto; }
    svg { position: relative; width: 100%; height: 100%; overflow: visible; }
    .radar { position: absolute; inset: 6% 13%; border-radius: 50%; overflow: hidden; opacity: 0.9;
             mask-image: radial-gradient(closest-side, #000 70%, transparent 100%); }
    .sweep { position: absolute; inset: 0; border-radius: 50%; animation: fs-spin 9s linear infinite;
             background: conic-gradient(from 0deg, rgba(229, 9, 20, 0.16), rgba(229, 9, 20, 0) 20%, transparent 100%); }
    .ring { fill: none; stroke: rgba(255, 255, 255, 0.06); stroke-dasharray: 2 6; }
    .link { stroke-width: 2; stroke-linecap: round; }
    .link.up { stroke: #b6d3ff; stroke-opacity: 0.75; stroke-dasharray: 6 8; animation: flow 1.6s linear infinite; }
    .link.partial { stroke: #f5b841; stroke-opacity: 0.7; stroke-dasharray: 3 7; }
    .link.down { stroke: #e50914; stroke-opacity: 0.55; stroke-dasharray: 2 9; }
    .link.unknown { stroke: rgba(255, 255, 255, 0.18); stroke-dasharray: 2 9; }
    @keyframes flow { to { stroke-dashoffset: -28; } }
    .node { --c: #71717a; }
    .node.online { --c: #7adf9b; }
    .node.offline { --c: #e50914; }
    .halo { fill: var(--c); fill-opacity: 0.1; transform-box: fill-box; transform-origin: center; }
    .node.online .halo { animation: beat 2.6s ease-out infinite; }
    .body { fill: #1c1d25; stroke: var(--c); stroke-width: 2; }
    .core { fill: var(--c); }
    @keyframes beat { 0% { transform: scale(0.75); fill-opacity: 0.35; } 100% { transform: scale(1.35); fill-opacity: 0; } }
    text { text-anchor: middle; fill: #fff; }
    .id { font-size: 13px; font-weight: 800; letter-spacing: 0.02em; }
    .host { font-size: 10.5px; fill: #a1a1aa; font-family: var(--fs-mono); }
  `,
})
export class FogMeshComponent {
  readonly states = input.required<NodeState[]>();
  protected readonly width = WIDTH;
  protected readonly height = HEIGHT;

  protected readonly nodes = computed<MeshNode[]>(() => {
    const states = this.states();
    const n = states.length;
    const radius = n <= 1 ? 0 : n === 2 ? 110 : 108;
    return states.map((state, i) => {
      const angle = -Math.PI / 2 + (2 * Math.PI * i) / Math.max(n, 1);
      return {
        id: state.node.id,
        host: state.node.host,
        x: Math.round(WIDTH / 2 + radius * Math.cos(angle)),
        y: Math.round(HEIGHT / 2 - 12 + radius * Math.sin(angle)),
        status: state.health === null ? 'unknown' : isOnline(state) ? 'online' : 'offline',
      };
    });
  });

  protected readonly links = computed<MeshLink[]>(() => {
    const nodes = this.nodes();
    const { cells } = connectivityMatrix(this.states());
    const links: MeshLink[] = [];
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i];
        const b = nodes[j];
        const state = linkState(cells[a.id]?.[b.id] ?? null, cells[b.id]?.[a.id] ?? null);
        links.push({ key: `${a.id}-${b.id}`, x1: a.x, y1: a.y, x2: b.x, y2: b.y, state, label: `${a.id} ↔ ${b.id}: ${state}` });
      }
    }
    return links;
  });

  protected readonly summary = computed(() => {
    const online = this.nodes().filter((n) => n.status === 'online').length;
    const up = this.links().filter((l) => l.state === 'up').length;
    return `Fog mesh: ${online} of ${this.nodes().length} nodes online, ${up} of ${this.links().length} peer links up`;
  });
}
