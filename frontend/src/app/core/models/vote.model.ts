/**
 * Voting round results (GET /rounds). Each node computes its own result from
 * the votes it received; the dashboard shows those results and never computes
 * an authoritative decision itself.
 */

import { ApiValidationError, array, date, hexId, integer, object, oneOf, optionalArray, optionalDate, string } from './validation';

export const ROUND_STATUSES = ['provisional', 'quorum_reached', 'final', 'insufficient_participation'] as const;
export type RoundStatus = (typeof ROUND_STATUSES)[number];

export const OUTCOMES = ['confirmed', 'rejected', 'inconclusive'] as const;
export type Outcome = (typeof OUTCOMES)[number];

export interface RoundResult {
  roundId: string;
  alertId: string;
  round: number;
  originNodeId: string;
  initiatorNodeId: string;
  /** The node that computed this result. */
  computedBy: string;
  status: RoundStatus;
  /** What the counted votes say; null exactly when participation was insufficient. */
  outcome: Outcome | null;
  confirmCount: number;
  rejectCount: number;
  abstainCount: number;
  eligibleVoters: string[];
  quorum: number;
  voters: string[];
  excludedVoters: string[];
  openedAt: Date;
  closesAt: Date;
  closedAt: Date | null;
  computedAt: Date;
}

export function isClosed(status: RoundStatus): boolean {
  return status === 'final' || status === 'insufficient_participation';
}

export function parseRoundResult(value: unknown, path = 'round'): RoundResult {
  const o = object(value, path);
  const status = oneOf(o['status'], ROUND_STATUSES, `${path}.status`);
  const outcome = o['outcome'] === null || o['outcome'] === undefined
    ? null : oneOf(o['outcome'], OUTCOMES, `${path}.outcome`);
  if ((outcome === null) !== (status === 'insufficient_participation')) {
    throw new ApiValidationError(`${path}.outcome`, `a value consistent with status ${status}`);
  }
  return {
    roundId: hexId(o['round_id'], `${path}.round_id`),
    alertId: hexId(o['alert_id'], `${path}.alert_id`),
    round: integer(o['round'], `${path}.round`),
    originNodeId: string(o['origin_node_id'], `${path}.origin_node_id`),
    initiatorNodeId: string(o['initiator_node_id'], `${path}.initiator_node_id`),
    computedBy: string(o['computed_by'], `${path}.computed_by`),
    status,
    outcome,
    confirmCount: integer(o['confirm_count'], `${path}.confirm_count`),
    rejectCount: integer(o['reject_count'], `${path}.reject_count`),
    abstainCount: integer(o['abstain_count'], `${path}.abstain_count`),
    eligibleVoters: array(o['eligible_voters'], `${path}.eligible_voters`, string),
    quorum: integer(o['quorum'], `${path}.quorum`),
    voters: array(o['voters'], `${path}.voters`, string),
    excludedVoters: optionalArray(o['excluded_voters'], `${path}.excluded_voters`, string),
    openedAt: date(o['opened_at'], `${path}.opened_at`),
    closesAt: date(o['closes_at'], `${path}.closes_at`),
    closedAt: optionalDate(o['closed_at'], `${path}.closed_at`),
    computedAt: date(o['computed_at'], `${path}.computed_at`),
  };
}

export function parseRoundList(value: unknown): RoundResult[] {
  return array(value, 'rounds', parseRoundResult);
}
