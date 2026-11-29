"""Collaborative voting on alerts, run independently by every fog node.

There is no coordinator and no fixed leader. Any node can open a voting
round on an alert it holds; every node stores the votes it receives and
computes the result itself, from its own copy of the votes. The full
protocol, its rules and its limitations are in ``docs/voting_protocol.md``.

One round, as seen by one node
------------------------------
1. A node opens round *n* on an alert (:meth:`VotingEngine.open_round`) and
   announces it to its peers (the alert's origin re-sends the alert first).
   The round closes ``round_timeout_seconds`` later.
2. Every eligible node (every known node except the alert's origin) that
   holds the alert evaluates it against its own data, casts **one** vote,
   stores it and sends it to every peer.
3. Each node counts the votes it holds (:func:`tally_round`): ``PROVISIONAL``
   until the quorum is reached, then ``QUORUM_REACHED``.
4. The round closes at its deadline, or as soon as every eligible node has
   voted. Its result is then ``FINAL`` (quorum reached: confirmed, rejected
   or inconclusive) or ``INSUFFICIENT_PARTICIPATION``, and is stored as is.
5. After insufficient participation the alert's origin opens the next round,
   up to ``max_rounds_per_alert``. A node never *opens* a round on an alert it
   holds a final result for, but it still takes part in a round its peers
   open: their view may differ (lost or late votes), and refusing would leave
   the origin unable to conclude. Its own standing stays its first final result.

This protocol is not Byzantine fault tolerant and does not guarantee that
all nodes reach the same result (see the limitations in docs/voting_protocol.md).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
from collections import Counter
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from fractions import Fraction
from ipaddress import IPv4Network, IPv6Network
from typing import TYPE_CHECKING, Annotated, Any, Protocol

from pydantic import BaseModel, ConfigDict, Field, model_validator

from fog_agent.models.alerts import Alert, AlertAssessment, effective_assessment
from fog_agent.models.common import utc_now
from fog_agent.models.votes import (
    MAX_EVIDENCE_REFERENCES,
    MAX_ROUND_NUMBER,
    RoundResult,
    RoundStatus,
    TallyOutcome,
    Vote,
    VoteDecision,
    VoteEvidence,
    VotingRound,
)
from fog_agent.storage import (
    AlertRepository,
    Database,
    EventRepository,
    PeerAlertRepository,
    RoundStoreResult,
    StoredRound,
    VoteRepository,
    VoteStoreResult,
)

if TYPE_CHECKING:
    from fog_agent.config.settings import Settings

logger = logging.getLogger(__name__)


# --- Policy -------------------------------------------------------------------------


class VotingConfig(BaseModel):
    """Voting settings, e.g. ``VOTING__ROUND_TIMEOUT_SECONDS=600``. Every node should use the same values."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    #: How long a round this node opens stays open.
    round_timeout_seconds: Annotated[float, Field(ge=5, le=86_400)] = 300.0
    #: Shortest and longest round accepted from a peer.
    min_round_seconds: Annotated[float, Field(ge=1, le=86_400)] = 30.0
    max_round_seconds: Annotated[float, Field(ge=1, le=7 * 86_400)] = 86_400.0
    #: Quorum: counted votes must be *more than* this share of the eligible voters.
    #: 0.5 means a strict majority of them (2 of 2, 2 of 3, 3 of 4).
    quorum_ratio: Annotated[float, Field(ge=0, lt=1)] = 0.5
    #: Majority: an outcome needs *more than* this share of the confirm + reject
    #: votes. Abstentions count for the quorum, not for the majority.
    majority_ratio: Annotated[float, Field(ge=0.5, lt=1)] = 0.5
    #: Rounds that may be held on one alert (new rounds follow insufficient participation).
    max_rounds_per_alert: Annotated[int, Field(ge=1, le=MAX_ROUND_NUMBER)] = 3
    #: Whether the alert's origin opens a new round after insufficient participation.
    reopen_on_insufficient_participation: bool = True
    #: Whether the running node puts each new local alert to a vote (otherwise it only shares it).
    open_rounds_for_local_alerts: bool = True
    #: How far before and after an alert's evidence span a voter looks for its own evidence.
    evidence_window_seconds: Annotated[float, Field(ge=0, le=86_400)] = 900.0
    #: How often open rounds are checked (deadlines, votes waiting for their alert).
    maintenance_interval_seconds: Annotated[float, Field(gt=0, le=3600)] = 5.0

    @model_validator(mode="after")
    def _ordered_durations(self) -> VotingConfig:
        if not self.min_round_seconds <= self.round_timeout_seconds <= self.max_round_seconds:
            raise ValueError("round_timeout_seconds must lie between min_round_seconds and max_round_seconds")
        return self


def quorum_size(eligible: int, ratio: float) -> int:
    """Smallest vote count strictly above ``ratio`` of ``eligible`` voters (at most all of them)."""
    if eligible < 1:
        raise ValueError("a round needs at least one eligible voter")
    return min(eligible, math.floor(Fraction(str(ratio)) * eligible) + 1)


def majority_outcome(confirm: int, reject: int, ratio: float) -> TallyOutcome:
    """Outcome of the decisive (confirm and reject) votes under the majority rule."""
    decisive = confirm + reject
    threshold = Fraction(str(ratio)) * decisive
    if decisive and confirm > threshold:
        return TallyOutcome.CONFIRMED
    if decisive and reject > threshold:
        return TallyOutcome.REJECTED
    return TallyOutcome.INCONCLUSIVE


def tally_round(
    round_: VotingRound,
    votes: Iterable[Vote],
    *,
    eligible: Iterable[str],
    config: VotingConfig,
    computed_by: str,
    now: datetime,
    conflicted: Iterable[str] = (),
    closing: bool = False,
) -> RoundResult:
    """Result of ``round_`` from the votes one node holds. A pure function.

    A vote counts if it belongs to this round, comes from an eligible node
    that sent no conflicting vote, and was cast no later than the deadline.
    The round is closed when ``closing`` is set, at its deadline, or once
    every eligible node has been heard from.
    """
    voters = tuple(sorted(set(eligible) - {round_.origin_node_id}))
    excluded = set(conflicted) & set(voters)
    counted: dict[str, Vote] = {}
    for vote in votes:
        voter = vote.voter_node_id
        if vote.round_id != round_.round_id or voter not in voters or voter in excluded:
            continue
        if vote.timestamp > round_.closes_at:
            continue
        if voter in counted and counted[voter].vote_id != vote.vote_id:
            excluded.add(voter)  # two different votes: count neither
            del counted[voter]
            continue
        counted[voter] = vote

    decisions = Counter(vote.decision for vote in counted.values())
    quorum = quorum_size(len(voters), config.quorum_ratio)
    reached = len(counted) >= quorum
    past_deadline = now >= round_.closes_at
    closed = closing or past_deadline or len(counted) + len(excluded) >= len(voters)
    if closed:
        status = RoundStatus.FINAL if reached else RoundStatus.INSUFFICIENT_PARTICIPATION
    else:
        status = RoundStatus.QUORUM_REACHED if reached else RoundStatus.PROVISIONAL
    outcome = None
    if status is not RoundStatus.INSUFFICIENT_PARTICIPATION:
        outcome = majority_outcome(decisions[VoteDecision.CONFIRM], decisions[VoteDecision.REJECT],
                                   config.majority_ratio)
    return RoundResult(
        round_id=round_.round_id,
        alert_id=round_.alert_id,
        round=round_.round,
        origin_node_id=round_.origin_node_id,
        initiator_node_id=round_.initiator_node_id,
        computed_by=computed_by,
        status=status,
        outcome=outcome,
        confirm_count=decisions[VoteDecision.CONFIRM],
        reject_count=decisions[VoteDecision.REJECT],
        abstain_count=decisions[VoteDecision.ABSTAIN],
        eligible_voters=voters,
        quorum=quorum,
        voters=tuple(sorted(counted)),
        excluded_voters=tuple(sorted(excluded)),
        opened_at=round_.opened_at,
        closes_at=round_.closes_at,
        # A round that ran to its deadline closed at the deadline, on every node.
        closed_at=(round_.closes_at if past_deadline else now) if closed else None,
        computed_at=now,
    )


# --- How this node decides its vote ---------------------------------------------------


class VoteEvaluator(Protocol):
    """Decides this node's vote on an alert from this node's own data."""

    async def evaluate(self, alert: Alert) -> tuple[VoteDecision, VoteEvidence]: ...


class LocalEvidenceEvaluator:
    """Default policy: compare the alert with what this node observed itself.

    Looks at the alert's source address over its evidence span, widened by
    ``window_seconds`` on both sides:

    =====================================================  ========
    This node                                              Vote
    =====================================================  ========
    alert has no source address                            ABSTAIN
    has the source in its allowlist (known legitimate)     REJECT
    raised an alert of its own on that source              CONFIRM
    saw traffic from it, but nothing it detected           ABSTAIN
    saw no traffic from it                                 ABSTAIN
    =====================================================  ========

    Seeing benign-looking traffic is not evidence against an alert raised
    elsewhere (nodes watch different networks and the attacker may target
    only one), so it leads to ABSTAIN, not REJECT.
    """

    def __init__(
        self,
        database: Database,
        *,
        allowlist: Iterable[IPv4Network | IPv6Network] = (),
        window_seconds: float = 900.0,
        max_references: int = 10,
    ) -> None:
        self._alerts = AlertRepository(database)
        self._events = EventRepository(database)
        self._allowlist = tuple(allowlist)
        self._window = timedelta(seconds=window_seconds)
        self._max_references = min(max_references, MAX_EVIDENCE_REFERENCES)

    async def evaluate(self, alert: Alert) -> tuple[VoteDecision, VoteEvidence]:
        source = alert.source_ip
        if source is None:
            return VoteDecision.ABSTAIN, VoteEvidence(
                summary="The alert names no source address, so this node has nothing to compare it with."
            )
        for network in self._allowlist:
            if source.version == network.version and source in network:
                return VoteDecision.REJECT, VoteEvidence(
                    summary=f"Source {source} is in this node's allowlist ({network}): "
                    "its activity is considered legitimate here."
                )
        since, until = alert.first_seen - self._window, alert.last_seen + self._window
        # Event time on both sides: when the activity happened, not when it was detected.
        own = await self._alerts.query(source_ip=str(source), seen_since=since, seen_until=until,
                                       limit=self._max_references)
        observed = await self._events.count(source_ip=str(source), since=since, until=until)
        if own:
            count = f"{len(own)}{'+' if len(own) == self._max_references else ''}"
            return VoteDecision.CONFIRM, VoteEvidence(
                summary=f"This node raised {count} alert(s) of its own on {source} in the same period.",
                related_alert_ids=tuple(a.alert_id for a in own),
                observed_events=observed,
            )
        if observed:
            sample = await self._events.query(source_ip=str(source), since=since, until=until,
                                              limit=self._max_references)
            return VoteDecision.ABSTAIN, VoteEvidence(
                summary=f"This node saw {observed} event(s) from {source} in the same period but detected "
                "nothing; that does not show the alert is wrong.",
                related_event_ids=tuple(e.event_id for e in sample),
                observed_events=observed,
            )
        return VoteDecision.ABSTAIN, VoteEvidence(summary=f"This node saw no traffic from {source} in the same period.")


# --- Engine -------------------------------------------------------------------------


class VoteTransport(Protocol):
    """Sends this node's alerts, round announcements and votes to its peers (``PeerClient``)."""

    async def broadcast_alert(self, alert: Alert) -> Mapping[str, Any]: ...

    async def broadcast_round(self, round_: VotingRound) -> Mapping[str, Any]: ...

    async def broadcast_vote(self, vote: Vote) -> Mapping[str, Any]: ...


class VotingError(Exception):
    """A voting request was refused."""


class UnknownAlertError(VotingError):
    """This node does not hold the alert."""


class NotEligibleError(VotingError):
    """The node may not do this (vote, or announce for another node)."""


class InvalidRoundError(VotingError):
    """The round announcement breaks this node's rules (duration, round number, deadline)."""


class RoundConflictError(VotingError):
    """The request contradicts what this node holds (decided alert, open round, other origin)."""


@dataclass(frozen=True, slots=True)
class VotingActivity:
    """What one maintenance pass did."""

    closed: list[RoundResult] = field(default_factory=list)
    reopened: list[VotingRound] = field(default_factory=list)
    cast: list[Vote] = field(default_factory=list)


class VotingEngine:
    """This node's part in collaborative voting: initiating, voting, counting, closing."""

    def __init__(
        self,
        node_id: str,
        peers: Iterable[str],
        database: Database,
        config: VotingConfig | None = None,
        *,
        transport: VoteTransport | None = None,
        evaluator: VoteEvaluator | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        if node_id != database.node_id:
            raise ValueError(f"database belongs to {database.node_id!r}, not {node_id!r}")
        self.node_id = node_id
        #: Every node this node knows: itself and its configured peers.
        self.members = frozenset({node_id, *peers})
        self.config = config if config is not None else VotingConfig()
        self.repository = VoteRepository(database)
        self.transport = transport
        self.evaluator = evaluator if evaluator is not None else LocalEvidenceEvaluator(
            database, window_seconds=self.config.evidence_window_seconds
        )
        self._own_alerts = AlertRepository(database)
        self._peer_alerts = PeerAlertRepository(database)
        self._clock = clock
        self._cast_lock = asyncio.Lock()
        self._wakeup = asyncio.Event()
        #: Own alerts' rounds that closed without enough votes, to reopen at the next tick
        #: (whichever path closed them: deadline check, a late vote, opening another round).
        self._to_reopen: list[RoundResult] = []

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        database: Database,
        *,
        transport: VoteTransport | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> VotingEngine:
        evaluator = LocalEvidenceEvaluator(
            database,
            allowlist=settings.detection.allowlist,
            window_seconds=settings.voting.evidence_window_seconds,
        )
        return cls(settings.node_id, [peer.node_id for peer in settings.peer_nodes], database, settings.voting,
                   transport=transport, evaluator=evaluator, clock=clock)

    def eligible_voters(self, origin_node_id: str) -> tuple[str, ...]:
        """Nodes that vote on an alert raised by ``origin_node_id``: every known node but the origin."""
        return tuple(sorted(self.members - {origin_node_id}))

    def notify(self) -> None:
        """Wake the maintenance loop (a round or an alert has arrived)."""
        self._wakeup.set()

    async def find_alert(self, alert_id: str) -> Alert | None:
        """The alert, whether this node raised it or received it from a peer."""
        own = await self._own_alerts.get(alert_id)
        if own is not None:
            return own
        received = await self._peer_alerts.get(alert_id)
        return received.alert if received is not None else None

    # Initiating ---------------------------------------------------------------

    async def open_round(self, alert_id: str, *, timeout_seconds: float | None = None) -> VotingRound:
        """Open the next round of votes on an alert this node holds, and announce it to the peers."""
        alert = await self.find_alert(alert_id)
        if alert is None:
            raise UnknownAlertError(f"this node holds no alert {alert_id}")
        if not self.eligible_voters(alert.origin_node_id):
            raise NotEligibleError("no node other than the alert's origin is known, so nobody can vote")
        timeout = self.config.round_timeout_seconds if timeout_seconds is None else timeout_seconds
        if not self.config.min_round_seconds <= timeout <= self.config.max_round_seconds:
            raise InvalidRoundError(
                f"a round lasts between {self.config.min_round_seconds:g} and {self.config.max_round_seconds:g} s"
            )
        await self._close_due_rounds()  # a round past its deadline closes before the next one opens
        rounds = await self.repository.rounds_for_alert(alert_id)
        self._check_not_decided(rounds)
        if any(stored.is_open for stored in rounds):
            raise RoundConflictError(f"a voting round on alert {alert_id} is already open")
        number = max((stored.round.round for stored in rounds), default=0) + 1
        if number > self.config.max_rounds_per_alert:
            raise RoundConflictError(f"alert {alert_id} already had {self.config.max_rounds_per_alert} rounds")

        now = self._clock()
        round_ = VotingRound(
            alert_id=alert_id,
            round=number,
            origin_node_id=alert.origin_node_id,
            initiator_node_id=self.node_id,
            opened_at=now,
            closes_at=now + timedelta(seconds=timeout),
        )
        stored = await self.repository.add_round(round_, received_from=self.node_id)
        logger.info(
            "voting round opened",
            extra={"event": "voting.round_opened", "round_id": round_.round_id, "alert_id": alert_id,
                   "round": number, "closes_at": round_.closes_at.isoformat(), "result": stored.value,
                   "eligible_voters": list(self.eligible_voters(alert.origin_node_id))},
        )
        if alert.origin_node_id == self.node_id:
            # Voters need the alert itself; re-sending it is safe (peers acknowledge duplicates).
            await self._send(self.transport.broadcast_alert if self.transport else None, alert)
        await self._send(self.transport.broadcast_round if self.transport else None, round_)
        current = await self.repository.get_round(round_.round_id)
        if current is not None:
            await self._cast_if_due(current)
        self.notify()
        return round_

    # Receiving ----------------------------------------------------------------

    async def receive_round(self, round_: VotingRound, *, sender: str) -> RoundStoreResult:
        """Record a round a peer opened. Raises :class:`VotingError` subclasses when refused."""
        if round_.initiator_node_id != sender:
            raise NotEligibleError("a node may only announce rounds it opened itself")
        if round_.origin_node_id not in self.members:
            raise InvalidRoundError(f"origin node {round_.origin_node_id!r} is not a known fog node")
        if not self.eligible_voters(round_.origin_node_id):
            raise InvalidRoundError("no node other than the alert's origin is known, so nobody can vote")
        if round_.round > self.config.max_rounds_per_alert:
            raise InvalidRoundError(f"at most {self.config.max_rounds_per_alert} rounds are held on one alert")
        if not self.config.min_round_seconds <= round_.duration_seconds <= self.config.max_round_seconds:
            raise InvalidRoundError(
                f"a round lasts between {self.config.min_round_seconds:g} and {self.config.max_round_seconds:g} s"
            )
        if round_.closes_at <= self._clock():
            raise InvalidRoundError("the round has already closed")
        alert = await self.find_alert(round_.alert_id)
        if alert is not None and alert.origin_node_id != round_.origin_node_id:
            raise RoundConflictError(f"this node holds alert {round_.alert_id} from {alert.origin_node_id}")
        # No _check_not_decided here: even if this node already holds a final result,
        # the initiator does not (its view differs), so this node still takes part.
        result = await self.repository.add_round(round_, received_from=sender)
        if result is RoundStoreResult.CONFLICT:
            raise RoundConflictError("this round is already known with another origin node")
        if result in (RoundStoreResult.INSERTED, RoundStoreResult.UPDATED):
            self.notify()
        logger.info(
            "voting round received",
            extra={"event": "voting.round_received", "round_id": round_.round_id, "alert_id": round_.alert_id,
                   "round": round_.round, "initiator_node_id": sender, "result": result.value},
        )
        return result

    async def receive_vote(self, vote: Vote, *, sender: str) -> VoteStoreResult:
        """Record a peer's vote. Raises :class:`NotEligibleError` if the voter may not vote."""
        if vote.voter_node_id != sender:
            raise NotEligibleError("a node may only submit its own votes")
        if vote.voter_node_id not in self.members:
            raise NotEligibleError(f"{vote.voter_node_id!r} is not a known fog node")
        stored = await self.repository.get_round(vote.round_id)
        if stored is not None:
            origin = stored.round.origin_node_id
        else:  # the vote arrived before its round: check against the alert, if held
            alert = await self.find_alert(vote.alert_id)
            origin = alert.origin_node_id if alert is not None else None
        if vote.voter_node_id == origin:
            raise NotEligibleError("the node that raised an alert does not vote on it")
        result = await self.repository.record(vote, received_from=sender)
        if result is VoteStoreResult.INSERTED and stored is not None:
            await self._close_if_complete(vote.round_id)
        return result

    # Voting -------------------------------------------------------------------

    async def cast_pending_votes(self) -> list[Vote]:
        """Vote in every open round where this node is eligible, holds the alert and has not voted."""
        cast = []
        for stored in await self.repository.open_rounds():
            vote = await self._cast_if_due(stored)
            if vote is not None:
                cast.append(vote)
        return cast

    async def _cast_if_due(self, stored: StoredRound) -> Vote | None:
        round_ = stored.round
        if not stored.is_open or self.node_id not in self.eligible_voters(round_.origin_node_id):
            return None
        async with self._cast_lock:  # never two different votes from this node in one round
            now = self._clock()
            if now >= round_.closes_at or await self.repository.vote_of(round_.round_id, self.node_id):
                return None
            alert = await self.find_alert(round_.alert_id)
            if alert is None or alert.origin_node_id != round_.origin_node_id:
                return None  # vote once the alert has arrived
            decision, evidence = await self.evaluator.evaluate(alert)
            vote = Vote.create(alert_id=round_.alert_id, round=round_.round, voter_node_id=self.node_id,
                               decision=decision, timestamp=now, evidence=evidence)
            if await self.repository.record(vote, received_from=self.node_id) is not VoteStoreResult.INSERTED:
                return None
        logger.info(
            "vote cast",
            extra={"event": "voting.vote_cast", "round_id": round_.round_id, "alert_id": round_.alert_id,
                   "round": round_.round, "decision": decision.value, "vote_id": vote.vote_id},
        )
        await self._send(self.transport.broadcast_vote if self.transport else None, vote)
        await self._close_if_complete(round_.round_id)
        return vote

    # Closing ------------------------------------------------------------------

    async def close_expired_rounds(self) -> list[RoundResult]:
        """Close open rounds past their deadline or with every eligible vote in. Returns their results."""
        return await self._close_due_rounds()

    async def _close_due_rounds(self) -> list[RoundResult]:
        closed = []
        for stored in await self.repository.open_rounds():
            if (await self._view(stored)).status.is_closed:
                closed.append(await self._close(stored.round.round_id))
        return [result for result in closed if result is not None]

    async def _close_if_complete(self, round_id: str) -> RoundResult | None:
        stored = await self.repository.get_round(round_id)
        if stored is None or not stored.is_open or not (await self._view(stored)).status.is_closed:
            return None
        return await self._close(round_id)

    async def _close(self, round_id: str) -> RoundResult | None:
        closed_now = False

        def decide(round_: VotingRound, votes: list[Vote], conflicted: frozenset[str]) -> RoundResult:
            nonlocal closed_now
            closed_now = True  # only called when this call actually closes the round
            return self._tally(round_, votes, conflicted, closing=True)

        result = await self.repository.close_round(round_id, decide)
        if result is not None and closed_now:
            if (self.config.reopen_on_insufficient_participation
                    and result.status is RoundStatus.INSUFFICIENT_PARTICIPATION
                    and result.origin_node_id == self.node_id
                    and result.round < self.config.max_rounds_per_alert):
                self._to_reopen.append(result)
                self.notify()
            logger.info(
                "voting round closed",
                extra={"event": "voting.round_closed", "round_id": round_id, "alert_id": result.alert_id,
                       "round": result.round, "status": result.status.value,
                       "outcome": result.outcome.value if result.outcome else None,
                       "confirm": result.confirm_count, "reject": result.reject_count,
                       "abstain": result.abstain_count, "quorum": result.quorum,
                       "missing_voters": list(result.missing_voters), "excluded_voters": list(result.excluded_voters)},
            )
        return result

    # Results ------------------------------------------------------------------

    async def result(self, round_id: str) -> RoundResult | None:
        """This node's result for a round: stored if closed, computed now if open."""
        stored = await self.repository.get_round(round_id)
        if stored is None:
            return None
        return stored.result if stored.result is not None else await self._view(stored)

    async def alert_result(self, alert_id: str) -> RoundResult | None:
        """The alert's standing: its final round if it has one, otherwise its latest round."""
        rounds = await self.repository.rounds_for_alert(alert_id)
        for stored in rounds:
            if stored.result is not None and stored.result.status is RoundStatus.FINAL:
                return stored.result
        if not rounds:
            return None
        latest = rounds[-1]
        return latest.result if latest.result is not None else await self._view(latest)

    async def list_results(self, *, alert_id: str | None = None, limit: int = 100) -> list[RoundResult]:
        rounds = await self.repository.list_rounds(alert_id=alert_id, limit=limit)
        return [stored.result if stored.result is not None else await self._view(stored) for stored in rounds]

    async def assessment(self, alert: Alert) -> AlertAssessment:
        """The alert's assessment, upgraded only by a final confirming round."""
        return effective_assessment(alert, await self.alert_result(alert.alert_id))

    async def _view(self, stored: StoredRound) -> RoundResult:
        round_id = stored.round.round_id
        votes = await self.repository.for_round(round_id)
        conflicted = await self.repository.conflicted_voters(round_id)
        return self._tally(stored.round, votes, conflicted)

    def _tally(
        self, round_: VotingRound, votes: Sequence[Vote], conflicted: Iterable[str], *, closing: bool = False
    ) -> RoundResult:
        return tally_round(round_, votes, eligible=self.eligible_voters(round_.origin_node_id), config=self.config,
                           computed_by=self.node_id, now=self._clock(), conflicted=conflicted, closing=closing)

    @staticmethod
    def _check_not_decided(rounds: Iterable[StoredRound]) -> None:
        for stored in rounds:
            if stored.result is not None and stored.result.status is RoundStatus.FINAL:
                raise RoundConflictError(
                    f"alert {stored.round.alert_id} already has a final result (round {stored.round.round})"
                )

    # Maintenance --------------------------------------------------------------

    async def tick(self) -> VotingActivity:
        """One maintenance pass: close due rounds, reopen own alerts' failed rounds, cast pending votes."""
        closed = await self._close_due_rounds()
        reopened = []
        while self._to_reopen:
            result = self._to_reopen.pop(0)
            try:
                reopened.append(await self.open_round(result.alert_id))
            except VotingError as exc:
                logger.info(
                    "not reopening voting round",
                    extra={"event": "voting.reopen_skipped", "alert_id": result.alert_id, "reason": str(exc)},
                )
        cast = await self.cast_pending_votes()
        return VotingActivity(closed=closed, reopened=reopened, cast=cast)

    async def rebroadcast(self) -> None:
        """Re-send this node's announcements and votes for rounds still open.

        The peer client's outbox lives in memory, so after a restart peers may
        be missing them; re-sending is safe (duplicates are acknowledged).
        """
        for stored in await self.repository.open_rounds():
            round_ = stored.round
            if round_.origin_node_id == self.node_id:
                alert = await self._own_alerts.get(round_.alert_id)
                if alert is not None:
                    await self._send(self.transport.broadcast_alert if self.transport else None, alert)
            if round_.initiator_node_id == self.node_id:
                await self._send(self.transport.broadcast_round if self.transport else None, round_)
            own = await self.repository.vote_of(round_.round_id, self.node_id)
            if own is not None:
                await self._send(self.transport.broadcast_vote if self.transport else None, own)

    async def run(self) -> None:
        """Maintenance loop; runs until cancelled."""
        await self._guarded(self.rebroadcast)
        while True:
            self._wakeup.clear()
            await self._guarded(self.tick)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wakeup.wait(), self.config.maintenance_interval_seconds)

    async def _guarded(self, step: Callable[[], Awaitable[object]]) -> None:
        try:
            await step()
        except Exception:  # noqa: BLE001 - voting maintenance must never stop the node
            logger.exception("voting maintenance failed", extra={"event": "voting.maintenance_error"})

    async def _send(self, broadcast: Callable[[Any], Awaitable[object]] | None, message: object) -> None:
        if broadcast is None:
            return
        try:
            await broadcast(message)
        except Exception:  # noqa: BLE001 - peers get it later (outbox, rebroadcast); keep voting locally
            logger.exception("could not send voting message to peers", extra={"event": "voting.send_failed"})
