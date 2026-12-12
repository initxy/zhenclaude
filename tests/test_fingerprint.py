import unittest

from relayaudit.probes.fingerprint import identify
from relayaudit.verdict import Verdict


class TestFingerprint(unittest.TestCase):
    def test_pool_header_is_signal_not_failure(self):
        result = identify({"anthropic-ratelimit-unified-requests": "1/50"},
                          "msg_01test0000test0000test00")
        finding = result.findings[0]
        self.assertEqual(finding.verdict, Verdict.UNKNOWN)
        self.assertEqual(result.raw["signals"][0]["kind"], "pool_header")

    def test_gateway_header_recognised(self):
        result = identify({"x-new-api-version": "1.0"}, None)
        self.assertEqual(result.raw["signals"][0]["kind"], "gateway_header")

    def test_noncanonical_message_id_flagged(self):
        result = identify({}, "chatcmpl-abc123")
        kinds = {s["kind"] for s in result.raw["signals"]}
        self.assertIn("message_id_shape", kinds)

    def test_clean_frame_passes(self):
        result = identify({"request-id": "req_x"}, "msg_01test0000test0000test00")
        self.assertEqual(result.findings[0].verdict, Verdict.PASS)
        self.assertEqual(result.raw["signals"], [])


if __name__ == "__main__":
    unittest.main()
