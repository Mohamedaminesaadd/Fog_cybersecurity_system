"""Vote and tally models for collaborative alert assessment.

These are data shapes only. The voting rules (eligibility, quorum, how
revisions and duplicates are resolved) live in ``fog_agent.voting`` and are
documented there. Results are always *provisional*: each node computes a tally
from the votes it has received so far, and nodes with different views of the
network can hold different tallies. This is not a consensus protocol and does
not tolerate Byzantine (malicious) nodes.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, NonNegativeInt, PositiveInt, model_validator

from fog_agent.models.common import HexDigest, NodeId, UtcDatetime

#: Upper bound on ``Vote.revision``. Votes arrive from peers, and an unbounded
#: integer would pass validation and then crash SQLite (INTEGER is 64-bit).
MAX_VOTE_REVISION = 2**31 - 1


class VoteDecision(StrEnum):
    """A node's assessment of an alert."""

    #: The voter considers the alert a real threat (for example, it saw related activity).
    CONFIRM = "confirm"
    #: The voter considers the alert a false positive.
    REJECT = "reject"
    #: The voter has no basis to judge (for example, the traffic is not visible to it).
    ABSTAIN = "abstain"


class Vote(BaseModel):
    """One node's vote on one alert.

    A node holds at most one current vote per alert. ``revision`` lets a voter
    change its mind (for example, abstain then confirm once it sees related
    traffic); receivers keep the highest revision. ``(alert_id, voter_node_id,
    revision)`` identifies a vote message, so re-delivered copies are duplicates.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: HexDigest
    voter_node_id: NodeId
    decision: VoteDecision
    reason: Annotated[str, Field(max_length=500)] = ""
    cast_at: UtcDatetime
    revision: Annotated[int, Field(ge=0, le=MAX_VOTE_REVISION)] = 0


class TallyOutcome(StrEnum):
    """Provisional outcome of the votes a node has seen for an alert."""

    #: Not enough votes yet to apply the decision rule.
    PENDING = "pending"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    #: Quorum reached but no side has the required majority (for example, a tie).
    INCONCLUSIVE = "inconclusive"


class VoteTally(BaseModel):
    """A node's provisional, locally computed tally for one alert."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: HexDigest
    outcome: TallyOutcome
    confirm_count: NonNegativeInt
    reject_count: NonNegativeInt
    abstain_count: NonNegativeInt
    #: Number of nodes whose votes count, including the local node.
    eligible_voters: PositiveInt
    #: Minimum number of distinct votes before the outcome can leave ``PENDING``.
    quorum: PositiveInt
    computed_at: UtcDatetime

    @property
    def votes_received(self) -> int:
        return self.confirm_count + self.reject_count + self.abstain_count

    @model_validator(mode="after")
    def _check_counts(self) -> VoteTally:
        if self.votes_received > self.eligible_voters:
            raise ValueError(
                f"{self.votes_received} votes counted but only {self.eligible_voters} eligible voters"
            )
        if self.quorum > self.eligible_voters:
            raise ValueError(
                f"quorum {self.quorum} exceeds the {self.eligible_voters} eligible voters"
            )
        return self
