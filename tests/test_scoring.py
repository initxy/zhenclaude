import unittest

from relayaudit.scoring import score
from relayaudit.verdict import Finding, ProbeResult, Verdict


def result(family, findings):
    return ProbeResult(family, True, findings)


def f(family, check, verdict, cap=None):
    return Finding(family, check, verdict, detail=check, hard_cap=cap)


class TestScoring(unittest.TestCase):
    def test_all_pass_is_100(self):
        results = [
            result("purity", [f("purity", "a", Verdict.PASS), f("purity", "b", Verdict.PASS)]),
            result("counting", [f("counting", "a", Verdict.PASS)]),
            result("signature", [f("signature", "a", Verdict.PASS)]),
            result("stability", [f("stability", "a", Verdict.PASS)]),
        ]
        summary = score(results)
        self.assertEqual(summary["reference_score"], 100.0)
        self.assertIsNone(summary["hard_cap_applied"])

    def test_unmeasured_families_earn_zero_not_a_free_pass(self):
        results = [
            result("purity", [f("purity", "a", Verdict.PASS)]),
            ProbeResult("counting", False, [f("counting", "a", Verdict.UNKNOWN)],
                        unavailable_reason="no key"),
            ProbeResult("signature", False, [], unavailable_reason="no key"),
            result("stability", [f("stability", "a", Verdict.PASS)]),
        ]
        summary = score(results)
        # Two families pass (25 each), two are unmeasured (0): total 50.
        self.assertEqual(summary["reference_score"], 50.0)
        self.assertTrue(summary["families"]["counting"]["unmeasured"])

    def test_hard_cap_pins_an_otherwise_high_score(self):
        results = [
            result("purity", [f("purity", "a", Verdict.PASS),
                              f("purity", "b", Verdict.ANOMALY, cap=75)]),
            result("counting", [f("counting", "a", Verdict.PASS)]),
            result("signature", [f("signature", "a", Verdict.PASS)]),
            result("stability", [f("stability", "a", Verdict.PASS)]),
        ]
        summary = score(results)
        # Purity earns 12.5; the rest 75; raw 87.5, capped to 75.
        self.assertEqual(summary["hard_cap_applied"], 75)
        self.assertEqual(summary["reference_score"], 75.0)

    def test_lowest_cap_wins(self):
        results = [
            result("purity", [f("purity", "a", Verdict.PASS),
                              f("purity", "b", Verdict.ANOMALY, cap=75)]),
            result("stability", [f("stability", "a", Verdict.PASS),
                                 f("stability", "b", Verdict.ANOMALY, cap=60)]),
        ]
        summary = score(results)
        self.assertEqual(summary["hard_cap_applied"], 60)

    def test_everything_unmeasured_is_zero(self):
        summary = score([ProbeResult("purity", False, [], unavailable_reason="x")])
        self.assertEqual(summary["reference_score"], 0.0)


if __name__ == "__main__":
    unittest.main()
