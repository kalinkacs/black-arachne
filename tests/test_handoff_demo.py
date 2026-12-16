import itertools
import unittest

from arachne.handoff_demo import Handoff, replay


class HandoffTests(unittest.TestCase):
    def test_no_owner_change_on_offer_or_wrong_candidate(self):
        handoff = Handoff()
        handoff.disconnect("response")
        offer = handoff.offer("endpoint")
        self.assertEqual(handoff.owner, "response")
        self.assertEqual(handoff.acknowledge("identity", offer), "wrong_candidate")
        self.assertEqual(handoff.owner, "response")

    def test_exact_expiry_is_not_acceptance(self):
        handoff = Handoff()
        handoff.disconnect("response")
        offer = handoff.offer("endpoint", ttl=2)
        handoff.advance(2)
        self.assertEqual(handoff.acknowledge("endpoint", offer), "stale")
        self.assertEqual(handoff.owner, "response")

    def test_only_one_outstanding_offer(self):
        handoff = Handoff()
        with self.assertRaises(ValueError):
            handoff.offer("endpoint")
        handoff.disconnect("response")
        handoff.offer("endpoint")
        with self.assertRaises(ValueError):
            handoff.offer("identity")

    def test_both_yield_but_named_candidate_can_explicitly_take_role(self):
        result = replay("double_yield")
        self.assertEqual(result["owner"], "endpoint")
        self.assertEqual(result["result"], "recommend_containment")
        self.assertEqual(sum(e["event"] == "accepted" for e in result["audit"]), 1)

    def test_expired_and_duplicate_messages_never_change_owner(self):
        result = replay("delayed_duplicate")
        self.assertEqual(result["owner"], "identity")
        self.assertEqual(result["host"], "A")
        self.assertFalse(result["action_executed"])
        events = [e["event"] for e in result["audit"]]
        self.assertEqual(events.count("accepted"), 1)
        self.assertEqual(events.count("stale"), 2)
        self.assertEqual(events.count("duplicate"), 1)

    def test_silence_leaves_case_for_review(self):
        result = replay("no_ack")
        self.assertIsNone(result["owner"])
        self.assertEqual(result["result"], "human_review")

    def test_ownership_does_not_override_evidence_rule(self):
        result = replay("mismatch")
        self.assertEqual(result["owner"], "endpoint")
        self.assertEqual(result["result"], "human_review")
        self.assertIsNone(result["host"])

    def test_every_order_of_late_duplicate_and_misdirected_replies(self):
        for order in itertools.permutations(range(4)):
            with self.subTest(order=order):
                handoff = Handoff()
                handoff.disconnect("response")
                old = handoff.offer("endpoint")
                handoff.advance(2)
                current = handoff.offer("identity")
                replies = [("identity", current), ("identity", current),
                           ("endpoint", old), ("endpoint", current)]
                for index in order:
                    handoff.acknowledge(*replies[index])
                self.assertEqual(handoff.owner, "identity")
                self.assertEqual(sum(e["event"] == "accepted" for e in handoff.audit), 1)
