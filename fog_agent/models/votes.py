"""Messages and results of the collaborative voting protocol (version 1).

These are data shapes only. The rules (who may vote, quorum and majority,
deadlines, duplicates) live in :mod:`fog_agent.voting.voting_engine` and are
documented in ``docs/voting_protocol.md``.

Two messages travel between nodes:

* :class:`VotingRound` opens a round of votes on one alert. Any node may open
  one; there is no coordinator.
* :class:`Vote` is one node's single vote in one round.

Every node computes its own :class:`RoundResult` from the votes it holds.
Nodes that received different votes can reach different results: this is
not a consensus protocol, and it does not tolerate Byzantine (malicious) nodes.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    NonNegativeInt,
    PositiveInt,
    ValidationInfo,
    field_validator,
    model_validator,
)

from fog_agent.models.common import HexDigest, NodeId, UtcDatetime, stable_hash

#: Version of the messages below. A node refuses messages of any other version.
VOTING_PROTOCOL_VERSION = 1
#: Upper bound on round numbers (the configured maximum per alert is lower).
MAX_ROUND_NUMBER = 1000
#: Most alert or event identifiers one vote can cite as evidence.
MAX_EVIDENCE_REFERENCES = 20
_MAX_COUNT = 2**31 - 1

RoundNumber = Annotated[int, Field(ge=1, le=MAX_ROUND_NUMBER, strict=True)]
ProtocolVersion = Annotated[int, Field(strict=True)]


def _supported_version(value: int) -> int:
    if value != VOTING_PROTOCOL_VERSION:
        raise ValueError(
            f"unsupported voting protocol version {value}; this node speaks version {VOTING_PROTOCOL_VERSION}"
        )
    return value


def compute_round_id(alert_id: str, round_number: int) -> str:
    """Identifier of round ``round_number`` on ``alert_id``.

    It does not depend on who opened the round, so two nodes opening the same
    round at the same time open *one* round (see the merge rule in docs/voting_protocol.md).
    """
    return stable_hash("vote-round", alert_id, round_number)


class VoteDecision(StrEnum):
    """A node's assessment of an alert."""

    #: The voter has its own evidence of the same activity (e.g. it raised a related alert).
    CONFIRM = "confirm"
    #: The voter has evidence that the alert is a false positive.
    REJECT = "reject"
    #: The voter has no basis to judge (for example, it cannot see that traffic).
    ABSTAIN = "abstain"


class VoteEvidence(BaseModel):
    """Why a node voted as it did: a short explanation and references to its own data."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    summary: Annotated[str, Field(max_length=500)] = ""
    #: This node's own alerts that support the vote.
    related_alert_ids: Annotated[tuple[HexDigest, ...], Field(max_length=MAX_EVIDENCE_REFERENCES)] = ()
    #: A sample of this node's own events that support the vote.
    related_event_ids: Annotated[tuple[HexDigest, ...], Field(max_length=MAX_EVIDENCE_REFERENCES)] = ()
    #: How many of its own events the voter examined for this vote.
    observed_events: Annotated[int, Field(ge=0, le=_MAX_COUNT)] = 0


class VotingRound(BaseModel):
    """Announcement that a round of votes on an alert is open until ``closes_at``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    protocol_version: ProtocolVersion = VOTING_PROTOCOL_VERSION
    alert_id: HexDigest
    round: RoundNumber = 1
    #: Node that raised the alert. It does not vote on it: its view is the alert itself.
    origin_node_id: NodeId
    #: Node that opened this round (any node may).
    initiator_node_id: NodeId
    opened_at: UtcDatetime
    #: Votes cast after this time are not counted.
    closes_at: UtcDatetime

    @field_validator("protocol_version")
    @classmethod
    def _check_version(cls, value: int) -> int:
        return _supported_version(value)

    @model_validator(mode="after")
    def _check_deadline(self) -> VotingRound:
        if self.closes_at <= self.opened_at:
            raise ValueError("closes_at must be after opened_at")
        return self

    @property
    def round_id(self) -> str:
        return compute_round_id(self.alert_id, self.round)

    @property
    def duration_seconds(self) -> float:
        return (self.closes_at - self.opened_at).total_seconds()


class Vote(BaseModel):
    """One node's vote in one round on one alert.

    ``vote_id`` is a hash of all other fields, so a re-delivered copy has the
    same identifier (a duplicate), and any other vote by the same node in the
    same round has a different one (a conflict). Build votes with
    :meth:`Vote.create`, which computes the identifier.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    vote_id: HexDigest
    protocol_version: ProtocolVersion = VOTING_PROTOCOL_VERSION
    alert_id: HexDigest
    round: RoundNumber = 1
    voter_node_id: NodeId
    decision: VoteDecision
    #: When the vote was cast (voter's clock).
    timestamp: UtcDatetime
    evidence: VoteEvidence = VoteEvidence()

    @field_validator("protocol_version")
    @classmethod
    def _check_version(cls, value: int) -> int:
        return _supported_version(value)

    @model_validator(mode="after")
    def _check_vote_id(self, info: ValidationInfo) -> Vote:
        if info.context and info.context.get("draft"):
            return self
        expected = compute_vote_id(self)
        if self.vote_id != expected:
            raise ValueError("vote_id does not match the vote's content")
        return self

    @classmethod
    def create(cls, **fields: Any) -> Vote:
        """Validate ``fields`` (everything except ``vote_id``) and compute the identifier."""
        draft = cls.model_validate({**fields, "vote_id": "0" * 64}, context={"draft": True})
        return draft.model_copy(update={"vote_id": compute_vote_id(draft)})

    @property
    def round_id(self) -> str:
        return compute_round_id(self.alert_id, self.round)


def compute_vote_id(vote: Vote) -> str:
    """Content hash of a vote, over every field except ``vote_id`` itself."""
    return stable_hash("vote", vote.model_dump(mode="json", exclude={"vote_id"}))


class RoundStatus(StrEnum):
    """How far a round has got, as seen by the node that computed the result."""

    #: The round is open and fewer votes than the quorum have arrived. The
    #: outcome shown is what the votes so far say; it can change.
    PROVISIONAL = "provisional"
    #: The round is open and the quorum is reached. The outcome can still
    #: change until the round closes.
    QUORUM_REACHED = "quorum_reached"
    #: The round is closed with the quorum reached: the outcome is fixed.
    FINAL = "final"
    #: The round closed without the quorum: there is no outcome.
    INSUFFICIENT_PARTICIPATION = "insufficient_participation"

    @property
    def is_closed(self) -> bool:
        return self in (RoundStatus.FINAL, RoundStatus.INSUFFICIENT_PARTICIPATION)


class TallyOutcome(StrEnum):
    """What the counted votes say, under the majority rule."""

    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    #: No side has the required majority (a tie, or every voter abstained).
    INCONCLUSIVE = "inconclusive"


class RoundResult(BaseModel):
    """One node's own result for one round. Other nodes compute theirs independently."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    round_id: HexDigest
    alert_id: HexDigest
    round: RoundNumber
    origin_node_id: NodeId
    initiator_node_id: NodeId
    #: Node that computed this result.
    computed_by: NodeId
    status: RoundStatus
    #: ``None`` exactly when participation was insufficient.
    outcome: TallyOutcome | None
    confirm_count: NonNegativeInt
    reject_count: NonNegativeInt
    abstain_count: NonNegativeInt
    #: Nodes allowed to vote (every known node except the alert's origin).
    eligible_voters: tuple[NodeId, ...]
    #: Counted votes needed for a result.
    quorum: PositiveInt
    #: Nodes whose vote is counted.
    voters: tuple[NodeId, ...]
    #: Nodes that sent conflicting votes in this round; none of their votes count.
    excluded_voters: tuple[NodeId, ...] = ()
    opened_at: UtcDatetime
    closes_at: UtcDatetime
    #: When this node closed the round; ``None`` while it is open.
    closed_at: UtcDatetime | None = None
    computed_at: UtcDatetime

    @model_validator(mode="after")
    def _check_consistency(self) -> RoundResult:
        eligible = set(self.eligible_voters)
        if not eligible:
            raise ValueError("a round needs at least one eligible voter")
        if self.quorum > len(eligible):
            raise ValueError(f"quorum {self.quorum} exceeds the {len(eligible)} eligible voters")
        if not set(self.voters) <= eligible or not set(self.excluded_voters) <= eligible:
            raise ValueError("counted and excluded voters must be eligible voters")
        if set(self.voters) & set(self.excluded_voters):
            raise ValueError("a voter cannot be both counted and excluded")
        if self.votes_counted != len(self.voters):
            raise ValueError("decision counts do not match the number of counted voters")
        if (self.outcome is None) != (self.status is RoundStatus.INSUFFICIENT_PARTICIPATION):
            raise ValueError("outcome must be empty exactly when participation is insufficient")
        if (self.closed_at is None) == self.status.is_closed:
            raise ValueError("closed_at must be set exactly when the round is closed")
        if self.origin_node_id in eligible:
            raise ValueError("the alert's origin cannot be an eligible voter")
        return self

    @property
    def votes_counted(self) -> int:
        return self.confirm_count + self.reject_count + self.abstain_count

    @property
    def missing_voters(self) -> tuple[str, ...]:
        """Eligible nodes whose vote has not arrived (unreachable, late, or not yet cast)."""
        heard = set(self.voters) | set(self.excluded_voters)
        return tuple(voter for voter in self.eligible_voters if voter not in heard)

    @property
    def final_outcome(self) -> TallyOutcome | None:
        """The outcome if it is final, else ``None``."""
        return self.outcome if self.status is RoundStatus.FINAL else None

