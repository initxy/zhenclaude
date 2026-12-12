import unittest

from relayaudit.budget import RequestBudget
from relayaudit.probes.stability import run_stability_probe
from relayaudit.verdict import Verdict

from fakes import FakeTarget


class TestStability(unittest.TestCase):
    def test_clean_stream_passes(self):
        result = run_stability_probe(FakeTarget(), "sk-t", "claude-opus-5-5",
                                     RequestBudget(15, 60))
        verdicts = {f.check: f.verdict for f in result.findings}
        self.assertEqual(verdicts["sse_order"], Verdict.PASS)
        self.assertEqual(verdicts["fake_stream"], Verdict.PASS)
        self.assertEqual(verdicts["usage_consistency"], Verdict.PASS)
        self.assertEqual(verdicts["error_unknown_model"], Verdict.PASS)
        self.assertEqual(verdicts["error_max_tokens"], Verdict.PASS)

    def test_uniform_chunks_flagged_fake_stream(self):
        result = run_stability_probe(FakeTarget(uniform_chunks=True), "sk-t",
                                     "claude-opus-5-5", RequestBudget(15, 60))
        finding = next(f for f in result.findings if f.check == "fake_stream")
        self.assertEqual(finding.verdict, Verdict.ANOMALY)
        self.assertEqual(finding.hard_cap, 70)

    def test_fallback_model_answering_unknown_model_is_anomaly(self):
        # Default FakeTarget refuses unknown models; flip it by checking the
        # pass path explicitly above, and here assert a 200-returning fake
        # would anomaly via a small inline subclass.
        class Always200(FakeTarget):
            def post_stream(self, path, headers, body_bytes):
                status, hdrs, chunks = super().post_stream(path, headers, body_bytes)
                if status == 404:
                    from fakes import thinking_sse
                    return 200, {"content-type": "text/event-stream"}, iter([thinking_sse()])
                return status, hdrs, chunks

        result = run_stability_probe(Always200(), "sk-t", "claude-opus-5-5",
                                     RequestBudget(15, 60))
        finding = next(f for f in result.findings if f.check == "error_unknown_model")
        self.assertEqual(finding.verdict, Verdict.ANOMALY)
        self.assertEqual(finding.hard_cap, 60)


if __name__ == "__main__":
    unittest.main()
