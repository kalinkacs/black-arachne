"""Offline four-role ballot replay. No network, host actions or external models."""

import argparse
import json
from collections import Counter
from dataclasses import dataclass

ROLES = frozenset(("coordinator", "endpoint", "identity", "response"))
QUORUM = 3


@dataclass(frozen=True)
class Vote:
    round: int
    voter: str
    candidate: str


class Ballot:
    """Single authoritative in-memory journal; partition views are read-only."""

    def __init__(self):
        self.round = 1
        self.votes = {}
        self.owner = None
        self.elected = None
        self.audit = []

    def record(self, event, **fields):
        self.audit.append(dict(event=event, round=self.round, **fields))

    def receive(self, vote):
        if vote.voter not in ROLES or vote.candidate not in ROLES:
            outcome = "unknown_role"
        elif vote.round != self.round:
            outcome = "stale" if vote.round < self.round else "future"
        elif vote.voter in self.votes:
            outcome = "duplicate" if self.votes[vote.voter] == vote.candidate else "conflict"
        elif self.elected is not None:
            outcome = "closed"
        else:
            self.votes[vote.voter] = vote.candidate
            outcome = "counted"
        self.record(outcome, vote_round=vote.round, voter=vote.voter, candidate=vote.candidate)
        if outcome == "counted":
            approvals = tuple(sorted(v for v, c in self.votes.items() if c == vote.candidate))
            if len(approvals) >= QUORUM:
                self.elected = vote.candidate
                self.record("candidate_elected", candidate=self.elected, approvals=approvals)
        return outcome

    def accept(self, candidate, round_number):
        if round_number != self.round or self.elected is None or candidate != self.elected:
            self.record("accept_rejected", candidate=candidate, vote_round=round_number)
            return False
        if self.owner is not None:
            self.record("duplicate_accept", candidate=candidate)
            return False
        self.owner = candidate
        approvals = tuple(sorted(v for v, c in self.votes.items() if c == candidate))
        self.record("owner_confirmed", owner=self.owner, approvals=approvals)
        return True

    def reopen(self, proposer):
        # No timeout is interpreted as a tie. Require all four distinct first-round ballots.
        if proposer not in ROLES or self.elected is not None or len(self.votes) != len(ROLES):
            self.record("restart_rejected", proposer=proposer)
            return False
        counts = dict(sorted(Counter(self.votes.values()).items()))
        self.record("round_closed_without_quorum", counts=counts)
        self.round += 1
        self.votes.clear()
        self.record("round_opened", proposer=proposer)
        return True


def partition_view(votes, round_number):
    """Count only unique visible voters. A view never authorizes an action."""
    distinct = {}
    for vote in votes:
        if vote.round != round_number or vote.voter not in ROLES or vote.candidate not in ROLES:
            continue
        if vote.voter in distinct and distinct[vote.voter] != vote.candidate:
            raise ValueError("conflicting vote in partition view")
        distinct[vote.voter] = vote.candidate
    return dict(sorted(Counter(distinct.values()).items()))


def replay():
    ballot = Ballot()
    left = (Vote(1, "coordinator", "endpoint"), Vote(1, "endpoint", "endpoint"))
    right = (Vote(1, "identity", "identity"), Vote(1, "response", "identity"))
    ballot.record("partition", views=[partition_view(left, 1), partition_view(right, 1)])
    ballot.record("connection_restored")
    for vote in (*left, *right):
        ballot.receive(vote)
    ballot.reopen("coordinator")
    first = Vote(2, "endpoint", "endpoint")
    for vote in (first, Vote(2, "identity", "endpoint"), right[-1], first,
                 Vote(2, "response", "endpoint")):
        ballot.receive(vote)
    ballot.accept("endpoint", 2)
    return dict(owner=ballot.owner, round=ballot.round, action_executed=False, audit=ballot.audit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print the full transcript")
    args = parser.parse_args()
    result = replay()
    if args.json:
        print(json.dumps(result, indent=2))
        return
    for event in result["audit"]:
        if event["event"] in {"partition", "round_closed_without_quorum", "round_opened",
                              "stale", "duplicate", "candidate_elected", "owner_confirmed"}:
            context = {k: v for k, v in event.items() if k not in ("event", "round")}
            print(f'round {event["round"]}: {event["event"]} {json.dumps(context)}')


if __name__ == "__main__":
    main()
