import unittest

from arachne.crew_demo import Observation, assess, run


class CrewDemoTests(unittest.TestCase):
    def test_flexible_handoff_requires_linked_evidence_and_recommends_only_a(self):
        replay = run("incident", "flexible")
        self.assertEqual((replay["decision"], replay["host"]), ("recommend_containment", "A"))
        self.assertIs(replay["action_executed"], False)
        self.assertEqual([e["event"] for e in replay["audit"][-2:]],
                         ["role_claim", "recommend_containment"])
        self.assertEqual(replay["audit"][-1]["evidence"], ["e3", "i2"])
        self.assertNotIn("response", replay["audit"][-3]["recipients"])

    def test_fixed_roles_send_same_evidence_to_review(self):
        replay = run("incident", "fixed")
        self.assertEqual(replay["decision"], "human_review")
        self.assertEqual(replay["audit"][-1]["reason"], "response_owner_unavailable")
        self.assertEqual(replay["audit"][-1]["evidence"], ["e3", "i2"])

    def test_live_owner_does_not_transfer_role(self):
        replay = run("incident", "intact")
        self.assertEqual(replay["audit"][-1]["actor"], "response")
        self.assertNotIn("role_claim", [e["event"] for e in replay["audit"]])

    def test_mismatched_process_does_not_trigger_action_or_transfer(self):
        for mode in ("fixed", "flexible", "intact"):
            replay = run("mismatch", mode)
            self.assertEqual(replay["decision"], "human_review")
            self.assertEqual(replay["audit"][-1]["reason"], "insufficient_linked_evidence")
            self.assertNotIn("role_claim", [e["event"] for e in replay["audit"]])

    def test_same_source_and_same_timestamp_do_not_corroborate(self):
        signal = Observation("e", "A", "child", "endpoint", "unexpected_execution")
        same_source = Observation("z", "A", "child", "endpoint", "credential_exposure")
        timing_only = Observation("t", "A", "child", "identity", "time_only")
        self.assertIsNone(assess([signal, same_source, timing_only]))

    def test_cross_host_match_is_not_evidence(self):
        signal = Observation("e", "A", "child", "endpoint", "unexpected_execution")
        wrong_host = Observation("i", "B", "child", "identity", "credential_exposure")
        self.assertIsNone(assess([signal, wrong_host]))
