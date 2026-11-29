import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, input } from '@angular/core';

import { VotingRow } from '../../core/services/derive';
import { ShortIdPipe } from '../pipes/na.pipe';
import { StatusBadgeComponent } from './status-badge';
import { VoteBarComponent } from './vote-bar';

/** A voting round as one node computed it: status, votes against the quorum, and the result. */
@Component({
  selector: 'app-round-tile',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [DatePipe, ShortIdPipe, StatusBadgeComponent, VoteBarComponent],
  template: `
    @let r = row().round;
    <article class="round tile" [class]="'round tile st-' + r.status">
      <header>
        <div class="id">
          <div class="alert mono" [title]="r.alertId">Alert {{ r.alertId | shortId: 10 }}</div>
          <h4>Round {{ r.round }}</h4>
        </div>
        <app-status-badge [label]="r.status.replace('_', ' ')" [status]="r.status" />
      </header>
      <app-vote-bar [round]="r" />
      <dl>
        <div><dt>Computed by</dt><dd>{{ r.computedBy }}</dd></div>
        <div><dt>Quorum</dt><dd>{{ row().participating.length }}/{{ r.quorum }}
          <app-status-badge [label]="row().quorumReached ? 'reached' : 'not reached'"
            [status]="row().quorumReached ? 'ok' : 'unknown'" /></dd></div>
        <div class="wide"><dt>Voters</dt><dd>{{ row().participating.join(', ') || 'none' }}
          @if (row().missing.length) { <span class="muted"> · missing {{ row().missing.join(', ') }}</span> }</dd></div>
      </dl>
      <footer>
        @if (row().finalResult; as result) {
          <span class="result" [class]="'result r-' + result.replace(' ', '-')">{{ result }}</span>
        } @else if (row().provisionalResult; as result) {
          <span class="result provisional">{{ result }} (may change)</span>
        } @else { <span class="result">—</span> }
        <span class="closes">closes {{ r.closesAt | date: 'HH:mm:ss' }}</span>
      </footer>
    </article>
  `,
  styles: `
    :host { display: block; min-width: 0; }
    .round { --st: var(--fs-text-dim); height: 100%; display: flex; flex-direction: column; gap: 14px; padding: 16px;
             border-top: 3px solid var(--st); }
    .st-provisional { --st: var(--fs-warn); }
    .st-quorum_reached { --st: var(--fs-blue); }
    .st-final { --st: var(--fs-ok); }
    .st-insufficient_participation { --st: #52525b; }
    header { display: flex; justify-content: space-between; align-items: flex-start; gap: 8px; }
    .alert { color: var(--fs-text-muted); font-size: 11.5px; }
    h4 { margin: 2px 0 0; font-size: 17px; font-weight: 750; }
    dl { margin: 0; display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .wide { grid-column: 1 / -1; }
    dt { font-size: 11px; color: var(--fs-text-muted); text-transform: uppercase; letter-spacing: 0.08em; font-weight: 600; }
    dd { margin: 2px 0 0; font-size: 13px; color: var(--fs-text-soft); display: flex; align-items: center; gap: 6px;
         flex-wrap: wrap; }
    footer { margin-top: auto; display: flex; justify-content: space-between; align-items: center; gap: 8px;
             padding-top: 12px; border-top: 1px solid var(--fs-border); }
    .result { font-weight: 750; font-size: 13.5px; text-transform: capitalize; min-width: 0; }
    .r-confirmed { color: var(--fs-red-text); }
    .r-rejected { color: var(--fs-blue); }
    .r-no-result { color: var(--fs-text-muted); }
    .provisional { color: var(--fs-warn); text-transform: none; }
    .closes { font-size: 12px; color: var(--fs-text-muted); white-space: nowrap; }
  `,
})
export class RoundTileComponent {
  readonly row = input.required<VotingRow>();
}
