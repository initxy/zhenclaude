import unittest

from relayaudit.budget import RequestBudget
from relayaudit.probes.counting import run_cache_probe, run_counting_probe
from relayaudit.probes.official import OfficialCounter
from relayaudit.verdict import Verdict

from fakes import FakeOfficial, FakeTarget


class TestCounting(unittest.TestCase):
    def test_without_official_key_unavailable(self):
        result = run_counting_probe(FakeTarget(), "sk-t", "claude-opus-5-5",
                                    RequestBudget(15, 60), official_counter=None)
        self.assertFalse(result.available)
        self.assertEqual(result.findings, [])

    def test_four_shapes_compared_to_live_baseline(self):
        target, official = FakeTarget(input_tokens=10), FakeOfficial(count=10)
        result = run_counting_probe(target, "sk-t", "claude-opus-5-5",
                                    RequestBudget(15, 60), OfficialCounter(official, "sk-o", RequestBudget(15, 60)))
        self.assertEqual(len(result.findings), 4)
        self.assertTrue(all(f.verdict is Verdict.PASS for f in result.findings))
        self.assertEqual(len(official.calls), 4)

    def test_inflated_target_usage_is_anomaly(self):
        target, official = FakeTarget(input_tokens=80), FakeOfficial(count=10)
        result = run_counting_probe(target, "sk-t", "claude-opus-5-5",
                                    RequestBudget(15, 60), OfficialCounter(official, "sk-o", RequestBudget(15, 60)))
        self.assertTrue(all(f.verdict is Verdict.ANOMALY for f in result.findings))
        self.assertTrue(all(f.hard_cap == 75 for f in result.findings))

    def test_cache_probe_unknown_without_threshold(self):
        result = run_cache_probe(FakeTarget(), "sk-t", "claude-opus-5-5",
                                 RequestBudget(15, 60), threshold=None)
        self.assertFalse(result.available)

    def test_cache_probe_above_threshold_writes_1h(self):
        target = FakeTarget()
        result = run_cache_probe(target, "sk-t", "claude-opus-4-7",
                                 RequestBudget(15, 60), threshold=2048)
        # Fake target reports no cache writes, so the above-threshold point anomalies.
        finding = next(f for f in result.findings if f.check == "threshold_point")
        self.assertEqual(finding.verdict, Verdict.ANOMALY)


if __name__ == "__main__":
    unittest.main()
