import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

import { RoundResult } from '../../core/models/vote.model';

/**
 * The votes a node counted for a round, as one bar over the eligible voters:
 * confirm, reject and abstain segments, the rest not (yet) heard, and a tick at the quorum.
 */
@Component({
  selector: 'app-vote-bar',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let r = round();
    <div class="bar" role="img" [attr.aria-label]="summary()">
      <span class="seg confirm" [style.width.%]="share(r.confirmCount)"></span>
      <span class="seg reject" [style.width.%]="share(r.rejectCount)"></span>
      <span class="seg abstain" [style.width.%]="share(r.abstainCount)"></span>
      @if (quorumAt() !== null) { <span class="quorum" [style.left.%]="quorumAt()" title="quorum"></span> }
    </div>
    <div class="legend">{{ r.confirmCount }} confirm · {{ r.rejectCount }} reject · {{ r.abstainCount }} abstain</div>
  `,
  styles: `
    :host { display: grid; gap: 6px; }
    .bar { position: relative; display: flex; height: 8px; border-radius: 8px; background: rgba(255, 255, 255, 0.08); }
    .seg { height: 100%; transition: width var(--fs-slow) var(--fs-ease); }
    .seg:first-child { border-radius: 8px 0 0 8px; }
    .confirm { background: var(--fs-red); }
    .reject { background: var(--fs-blue); }
    .abstain { background: #52525b; }
    .quorum { position: absolute; top: -3px; bottom: -3px; width: 2px; margin-left: -1px; border-radius: 2px;
              background: #fff; box-shadow: 0 0 0 2px var(--fs-card); }
    .legend { font-size: 12px; color: var(--fs-text-muted); font-variant-numeric: tabular-nums; }
  `,
})
export class VoteBarComponent {
  readonly round = input.required<RoundResult>();
  private readonly total = computed(() => {
    const r = this.round();
    return Math.max(r.eligibleVoters.length, r.confirmCount + r.rejectCount + r.abstainCount, 1);
  });
  protected readonly quorumAt = computed(() => {
    const r = this.round();
    return r.quorum > 0 && r.quorum <= this.total() ? (r.quorum / this.total()) * 100 : null;
  });
  protected readonly summary = computed(() => {
    const r = this.round();
    return `${r.confirmCount} confirm, ${r.rejectCount} reject, ${r.abstainCount} abstain out of `
      + `${r.eligibleVoters.length} eligible voters; quorum ${r.quorum}`;
  });

  protected share(count: number): number {
    return (count / this.total()) * 100;
  }
}
