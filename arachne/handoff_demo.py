"""Offline role handoff replay: four roles, a single in-memory ledger, no actions."""

import argparse
import json
from dataclasses import dataclass

from .crew_demo import Observation, assess

ROLES = frozenset(("response", "coordinator", "endpoint", "identity"))


@dataclass(frozen=True)
class Offer:
    number: int
    candidate: str
    expires: int


class Handoff:
    """Only an explicit, current acceptance changes the recorded owner."""

    def __init__(self):
        self.owner = "response"
        self.online = set(ROLES)
        self.pending = None
        self.accepted = None
        self.number = 0
        self.now = 0
        self.audit = []

    def _event(self, event, **fields):
        self.audit.append(dict(tick=self.now, event=event, owner=self.owner, **fields))

    def advance(self, tick):
        if tick < self.now:
            raise ValueError("clock cannot go backwards")
        self.now = tick
        if self.pending and tick >= self.pending.expires:
            self._event("offer_expired", offer=self.pending.number)
            self.pending = None

    def disconnect(self, role):
        self.online.discard(role)
        self._event("offline", actor=role)

    def offer(self, candidate, ttl=2):
        if self.owner in self.online or self.pending is not None:
            raise ValueError("cannot replace a reachable owner or an outstanding offer")
        if candidate not in self.online or ttl <= 0:
            raise ValueError("candidate must be reachable; duration must be positive")
        self.number += 1
        self.pending = Offer(self.number, candidate, self.now + ttl)
        self._event("offered", actor=candidate, offer=self.number,
                    expires=self.pending.expires)
        return self.number

    def acknowledge(self, candidate, number):
        if self.accepted == (candidate, number):
            outcome = "duplicate"
        elif not self.pending or number != self.pending.number:
            outcome = "stale"
        elif candidate != self.pending.candidate:
            outcome = "wrong_candidate"
        elif candidate not in self.online:
            outcome = "offline"
        else:
            self.owner = candidate
            self.accepted = (candidate, number)
            self.pending = None
            outcome = "accepted"
        self._event(outcome, actor=candidate, offer=number)
        return outcome


def replay(case):
    handoff = Handoff()
    handoff.disconnect("response")
    handoff.disconnect("coordinator")
    endpoint = Observation("e1", "A", "proc-1", "endpoint", "unexpected_execution")
    identity = Observation("i1", "A", "proc-2" if case == "mismatch" else "proc-1",
                           "identity", "credential_exposure")
    first = handoff.offer("endpoint")
    if case == "double_yield":
        # Both want the other to own it; neither statement is acceptance.
        handoff._event("defers", actor="endpoint", to="identity")
        handoff._event("defers", actor="identity", to="endpoint")
        handoff.acknowledge("identity", first)  # can't accept an unaddressed offer
        handoff.advance(1)
        handoff.acknowledge("endpoint", first)
    elif case == "delayed_duplicate":
        handoff.disconnect("endpoint")
        handoff.advance(2)
        second = handoff.offer("identity")
        handoff.acknowledge("endpoint", first)  # old reply arrives during new offer
        handoff.acknowledge("identity", second)
        handoff.acknowledge("identity", second)
        handoff.acknowledge("endpoint", first)  # same old reply arrives again
    elif case == "no_ack":
        handoff.advance(2)
        handoff.offer("identity")
        handoff.advance(4)
    elif case == "mismatch":
        handoff.acknowledge("endpoint", first)
    else:
        raise ValueError("unknown scenario")

    owner = handoff.owner if handoff.owner in handoff.online else None
    conclusion = assess([endpoint, identity])
    if not owner or not conclusion:
        result = "human_review"
        evidence_ids = []
        host = None
    else:
        host, _, evidence_ids = conclusion
        result = "recommend_containment"
    handoff._event(result, actor=owner, host=host, evidence=evidence_ids)
    return dict(case=case, owner=owner, result=result, host=host,
                action_executed=False, audit=handoff.audit)


CASES = ("double_yield", "delayed_duplicate", "no_ack", "mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=(*CASES, "all"), default="all")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    results = [replay(case) for case in (CASES if args.case == "all" else (args.case,))]
    if args.json:
        print(json.dumps(results, indent=2))
        return
    for result in results:
        print(f'{result["case"]:18} {result["result"]:23} '
              f'owner={result["owner"] or "-"} host={result["host"] or "-"} '
              f'tick={result["audit"][-1]["tick"]}')


if __name__ == "__main__":
    main()
