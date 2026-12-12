import unittest

from relayaudit.budget import RequestBudget
from relayaudit.probes.purity import run_purity_probe
from relayaudit.verdict import Verdict

from fakes import FakeTarget


def names(result):
    return {f.check: f.verdict for f in result.findings}


class TestPurity(unittest.TestCase):
    def test_clean_relay_passes_with_snapshot_baseline(self):
        target = FakeTarget(input_tokens=10)
        result = run_purity_probe(target, "sk-t", "claude-opus-5-5",
                                  RequestBudget(15, 60), official_counter=None)
        self.assertTrue(result.available)
        verdicts = names(result)
        self.assertEqual(verdicts["hi_baseline"], Verdict.PASS)
        self.assertEqual(verdicts["dump_disclosure"], Verdict.PASS)
        self.assertEqual(verdicts["identity_echo"], Verdict.PASS)
        self.assertEqual(verdicts["canary"], Verdict.PASS)
        self.assertEqual(verdicts["ua_conditional"], Verdict.PASS)

    def test_inflated_usage_is_anomaly_against_snapshot(self):
        target = FakeTarget(input_tokens=42)
        result = run_purity_probe(target, "sk-t", "claude-opus-5-5",
                                  RequestBudget(15, 60), official_counter=None)
        finding = next(f for f in result.findings if f.check == "hi_baseline")
        self.assertEqual(finding.verdict, Verdict.ANOMALY)
        self.assertEqual(finding.hard_cap, 75)

    def test_unknown_model_goes_unknown_not_pass(self):
        target = FakeTarget()
        result = run_purity_probe(target, "sk-t", "claude-mystery-9",
                                  RequestBudget(15, 60), official_counter=None)
        finding = next(f for f in result.findings if f.check == "hi_baseline")
        self.assertEqual(finding.verdict, Verdict.UNKNOWN)

    def test_identity_sentence_in_dump_is_hard_anomaly(self):
        target = FakeTarget(identity_in_dump=True)
        result = run_purity_probe(target, "sk-t", "claude-opus-5-5",
                                  RequestBudget(15, 60), official_counter=None)
        finding = next(f for f in result.findings if f.check == "identity_echo")
        self.assertEqual(finding.verdict, Verdict.ANOMALY)
        self.assertEqual(finding.hard_cap, 80)

    def test_canary_leak_and_ua_conditional_routing(self):
        target = FakeTarget(canary_leak=True, ua_extra_input=20)
        result = run_purity_probe(target, "sk-t", "claude-opus-5-5",
                                  RequestBudget(15, 60), official_counter=None)
        verdicts = names(result)
        self.assertEqual(verdicts["canary"], Verdict.ANOMALY)
        self.assertEqual(verdicts["ua_conditional"], Verdict.ANOMALY)

    def test_live_official_counter_overrides_snapshot(self):
        target = FakeTarget(input_tokens=12)
        result = run_purity_probe(target, "sk-t", "claude-opus-5-5",
                                  RequestBudget(15, 60), official_counter=lambda body: 11)
        finding = next(f for f in result.findings if f.check == "hi_baseline")
        self.assertEqual(finding.verdict, Verdict.PASS)
        self.assertEqual(finding.evidence["baseline_source"], "official count_tokens (live)")


if __name__ == "__main__":
    unittest.main()
