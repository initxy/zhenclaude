import unittest

from relayaudit.config import build
from relayaudit.runner import run_all

from fakes import FakeOfficial, FakeTarget


class TestRunnerEndToEnd(unittest.TestCase):
    def _cfg(self, with_official=True):
        return build("https://relay.example/", "sk-target-secret",
                     "claude-opus-5-5",
                     "sk-official-secret" if with_official else None, False)

    def test_full_run_with_official_key(self):
        target, official = FakeTarget(), FakeOfficial()
        report = run_all(self._cfg(), target, official, deadline_s=60)
        families = {p["family"]: p for p in report["probes"]}
        self.assertEqual(set(families), {"purity", "counting", "signature", "stability", "channel"})
        self.assertLessEqual(report["requests"]["target"], report["requests"]["cap"])
        self.assertGreater(report["requests"]["target"], 0)
        self.assertGreater(report["requests"]["official"], 0)
        self.assertIsNotNone(report["score"]["reference_score"])
        # Every check on the clean fake is pass or unknown, never anomaly.
        for probe in report["probes"]:
            for finding in probe["findings"]:
                self.assertNotEqual(finding["verdict"], "anomaly",
                                    f"{probe['family']}/{finding['check']}: {finding['detail']}")

    def test_run_without_official_key_marks_families_unavailable(self):
        target = FakeTarget()
        report = run_all(self._cfg(with_official=False), target, None, deadline_s=60)
        families = {p["family"]: p for p in report["probes"]}
        self.assertFalse(families["counting"]["available"])
        self.assertFalse(families["signature"]["available"])
        self.assertTrue(families["purity"]["available"])
        self.assertTrue(families["stability"]["available"])
        self.assertEqual(report["requests"]["official"], 0)

    def test_budget_exhaustion_degrades_to_unknown(self):
        target, official = FakeTarget(), FakeOfficial()
        cfg = self._cfg()
        object.__setattr__(cfg, "max_target_requests", 2)
        report = run_all(cfg, target, official, deadline_s=60)
        # The run still completes and renders; later families show unknowns.
        self.assertIn("score", report)
        verdicts = [f["verdict"] for p in report["probes"] for f in p["findings"]]
        self.assertIn("unknown", verdicts)

    def test_keys_never_appear_in_serialized_report(self):
        target, official = FakeTarget(), FakeOfficial()
        import json
        report = run_all(self._cfg(), target, official, deadline_s=60)
        blob = json.dumps(report)
        self.assertNotIn("sk-target-secret", blob)
        self.assertNotIn("sk-official-secret", blob)


if __name__ == "__main__":
    unittest.main()
