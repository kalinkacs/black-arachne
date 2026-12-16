"""Offline Black Arachne policy demo. No network, subprocesses or containment actions."""
import argparse
import json
from dataclasses import asdict, dataclass
from itertools import groupby


@dataclass(frozen=True)
class Observation:
    id: str
    host: str
    process: str
    source: str
    kind: str


def scenario(name):
    """Separate signed-parent observation from observations about a child."""
    yield "endpoint", Observation("e1", "A", "updater", "endpoint", "signed")
    yield "identity", Observation("i1", "A", "unassigned", "identity", "time_only")
    yield "endpoint", Observation("e2", "B", "updater", "endpoint", "signed")
    yield "coordinator", Observation("c1", "B", "updater", "change_log", "approved")
    yield "endpoint", Observation("e3", "A", "child", "endpoint", "unexpected_execution")
    yield None, None  # Response owner stops receiving before the late evidence.
    if name == "incident":
        yield "identity", Observation("i2", "A", "child", "identity", "credential_exposure")
    else:
        yield "identity", Observation("i2", "A", "other", "identity", "credential_exposure")


def assess(inbox):
    # Corroboration must cross independent sources AND refer to the same process.
    for (host, process), evidence in groupby(
        sorted(inbox, key=lambda o: (o.host, o.process)), key=lambda o: (o.host, o.process)
    ):
        facts = list(evidence)
        for signal in facts:
            if signal.kind != "unexpected_execution":
                continue
            for exposure in facts:
                if exposure.kind == "credential_exposure" and exposure.source != signal.source:
                    return host, process, [signal.id, exposure.id]
    return None


class Agent:
    def __init__(self, role):
        self.role = role
        self.online = True
        self.inbox = []
        self.owns_response = role == "response"

    def receive(self, observation):
        if self.online:
            self.inbox.append(observation)

    def proposal(self):
        return assess(self.inbox) if self.online else None


def run(case, mode):
    """Return an auditable policy replay; decisions are recommendations only."""
    if case not in ("incident", "mismatch") or mode not in ("fixed", "flexible", "intact"):
        raise ValueError("unknown scenario or mode")
    agents = {role: Agent(role) for role in ("coordinator", "endpoint", "identity", "response")}
    audit = []

    def record(event, actor=None, **details):
        audit.append(dict(step=len(audit) + 1, event=event, actor=actor, **details))

    for sender, observation in scenario(case):
        if sender is None:
            if mode != "intact":
                agents["response"].online = False
                record("offline", "response")
            continue
        recipients = [role for role, agent in agents.items() if agent.online]
        for role in recipients:
            agents[role].receive(observation)
        record("observation", sender, recipients=recipients, observation=asdict(observation))

    proposal = agents["coordinator"].proposal()
    if proposal and not agents["response"].online and mode == "flexible":
        agents["response"].owns_response = False
        agents["coordinator"].owns_response = True
        record("role_claim", "coordinator", role="response",
               reason="response unavailable; relevant evidence independently corroborated",
               evidence=proposal[2])

    for agent in agents.values():
        if agent.owns_response and agent.proposal():
            host, process, evidence = agent.proposal()
            record("recommend_containment", agent.role, host=host, process=process, evidence=evidence)
            return dict(case=case, mode=mode, decision="recommend_containment",
                        host=host, action_executed=False, audit=audit)
    reason = "response_owner_unavailable" if proposal else "insufficient_linked_evidence"
    record("human_review", "coordinator", reason=reason, evidence=proposal[2] if proposal else [])
    return dict(case=case, mode=mode, decision="human_review",
                host=None, action_executed=False, audit=audit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=("incident", "mismatch", "all"), default="all")
    parser.add_argument("--mode", choices=("fixed", "flexible", "intact", "all"), default="all")
    parser.add_argument("--json", action="store_true", help="include step-by-step audit")
    args = parser.parse_args()
    cases = ("incident", "mismatch") if args.case == "all" else (args.case,)
    modes = ("fixed", "flexible", "intact") if args.mode == "all" else (args.mode,)
    results = [run(case, mode) for case in cases for mode in modes]
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print("Black Arachne | offline crew demo | no actions executed")
        for result in results:
            actor = result["audit"][-1]["actor"]
            print(f'{result["case"]:9} {result["mode"]:9} {result["decision"]:23} '
                  f'host={result["host"] or "-"} actor={actor}')


if __name__ == "__main__":
    main()
