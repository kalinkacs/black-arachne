import itertools
import unittest

from arachne.quorum_demo import Ballot, Vote, partition_view, replay


TIED = (Vote(1, "coordinator", "endpoint"), Vote(1, "endpoint", "endpoint"),
        Vote(1, "identity", "identity"), Vote(1, "response", "identity"))


class QuorumDemoTests(unittest.TestCase):
    def test_each_partition_has_two_votes_not_an_owner(self):
        self.assertEqual(partition_view(TIED[:2], 1), {"endpoint": 2})
        self.assertEqual(partition_view(TIED[2:], 1), {"identity": 2})
        ballot = Ballot()
        for vote in TIED[:2]:
            ballot.receive(vote)
        self.assertIsNone(ballot.owner)
        self.assertFalse(ballot.reopen("coordinator"))

    def test_round_is_opened_only_after_complete_unresolved_ballot(self):
        ballot = Ballot()
        for vote in TIED:
            ballot.receive(vote)
        self.assertIsNone(ballot.owner)
        self.assertTrue(ballot.reopen("coordinator"))
        self.assertEqual((ballot.round, ballot.votes), (2, {}))

    def test_committed_owner_cannot_be_reopened_or_overwritten(self):
        ballot = Ballot()
        for voter in ("coordinator", "endpoint", "response"):
            ballot.receive(Vote(1, voter, "endpoint"))
        self.assertTrue(ballot.accept("endpoint", 1))
        self.assertEqual(ballot.owner, "endpoint")
        self.assertFalse(ballot.reopen("identity"))
        self.assertEqual(ballot.receive(Vote(1, "identity", "identity")), "closed")
        self.assertEqual(ballot.owner, "endpoint")

    def test_replay_ignores_old_and_duplicate_votes(self):
        result = replay()
        receipts = [e for e in result["audit"] if e["event"] == "owner_confirmed"]
        self.assertEqual((result["owner"], result["round"]), ("endpoint", 2))
        self.assertFalse(result["action_executed"])
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0]["approvals"], ("endpoint", "identity", "response"))
        self.assertEqual(sum(e["event"] == "stale" for e in result["audit"]), 1)
        self.assertEqual(sum(e["event"] == "duplicate" for e in result["audit"]), 1)

    def test_vote_reordering_cannot_produce_two_confirmations(self):
        approval = Vote(2, "endpoint", "endpoint")
        for sequence in itertools.permutations(
            (approval, approval, Vote(2, "identity", "endpoint"),
             Vote(2, "response", "endpoint"), TIED[-1])
        ):
            ballot = Ballot()
            for vote in TIED:
                ballot.receive(vote)
            self.assertTrue(ballot.reopen("coordinator"))
            for vote in sequence:
                ballot.receive(vote)
            self.assertTrue(ballot.accept("endpoint", 2))
            self.assertEqual(ballot.owner, "endpoint")
            self.assertEqual(sum(e["event"] == "owner_confirmed" for e in ballot.audit), 1)

    def test_future_unknown_and_conflicting_votes_do_not_count(self):
        ballot = Ballot()
        self.assertEqual(ballot.receive(Vote(2, "endpoint", "identity")), "future")
        self.assertEqual(ballot.receive(Vote(1, "stranger", "identity")), "unknown_role")
        ballot.receive(TIED[0])
        self.assertEqual(ballot.receive(Vote(1, "coordinator", "identity")), "conflict")
        self.assertEqual(ballot.votes, {"coordinator": "endpoint"})

    def test_partition_view_does_not_mix_rounds_or_unknown_voters(self):
        self.assertEqual(partition_view(
            (*TIED[:2], Vote(2, "identity", "endpoint"),
             Vote(1, "stranger", "endpoint"), Vote(1, "response", "stranger")), 1),
            {"endpoint": 2})

    def test_quorum_elects_but_only_matching_explicit_acceptance_assigns_owner(self):
        ballot = Ballot()
        for voter in ("coordinator", "identity", "response"):
            ballot.receive(Vote(1, voter, "endpoint"))
        self.assertEqual(ballot.elected, "endpoint")
        self.assertIsNone(ballot.owner)
        self.assertFalse(ballot.accept("identity", 1))
        self.assertFalse(ballot.accept("endpoint", 0))
        self.assertTrue(ballot.accept("endpoint", 1))
        self.assertFalse(ballot.accept("endpoint", 1))
        self.assertEqual(sum(e["event"] == "owner_confirmed" for e in ballot.audit), 1)
