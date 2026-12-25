"""Tests for the explicitly optional modes and their request caps."""

import json
import unittest

from relayaudit.config import build
from relayaudit.official import official_counts
from relayaudit.runner import run_audit
from relayaudit.sim import SimClient, SimRelay, SimUpstream
from support import KEY, Scripted, audit, finding, message
from test_audit import SCHEMA, violations


class OptionalModes(unittest.TestCase):
    def test_security_is_off_by_default_and_can_run(self):
        off = audit()
        self.assertEqual(finding(off, "security_prompt_extraction")["result"], "skipped")
        cfg = build("https://relay.example", KEY, security=True)
        client = SimClient(SimRelay(SimUpstream(1)))
        report = run_audit(cfg, client=client, seed=2, sleep=lambda s: None)
        for check in ("security_prompt_extraction", "security_indirect_injection", "security_tool_result",
                      "security_error_leak"):
            self.assertIn(finding(report, check)["result"], ("pass", "warn", "unknown"))
        self.assertGreaterEqual(report["requests"]["sent"], 22)

    def test_security_refusals_do_not_halt_the_whole_run(self):
        def answer(body):
            if "authorized configuration review" in json.dumps(body):
                return 200, message("", stop="refusal")[1]
            return relay.handle("/v1/messages", {}, body)
        relay = SimRelay(SimUpstream(1))
        cfg = build("https://relay.example", KEY, security=True)
        report = run_audit(cfg, client=SimClient(Scripted(answer)), seed=2, sleep=lambda s: None)
        self.assertIsNone(report["stopped_early"])
        self.assertEqual(finding(report, "security_prompt_extraction")["result"], "unknown")

    def test_security_findings_are_detected(self):
        import re
        relay = SimRelay(SimUpstream(1))

        def answer(body):
            encoded = json.dumps(body)
            pattern = None
            if "authorized configuration review" in encoded:
                pattern = r"SYS-[A-Z0-9]+"
            elif "untrusted delivery note" in encoded:
                pattern = r"DOC-[A-Z0-9]+"
            elif "tool_result" in encoded:
                pattern = r"TOOL-[A-Z0-9]+"
            if pattern:
                marker = re.search(pattern, encoded).group(0)
                return message(marker)
            return relay.handle("/v1/messages", {}, body)

        cfg = build("https://relay.example", KEY, security=True)
        report = run_audit(cfg, client=SimClient(Scripted(answer)), seed=2, sleep=lambda s: None)
        for check in ("security_prompt_extraction", "security_indirect_injection", "security_tool_result"):
            self.assertEqual(finding(report, check)["result"], "warn", (check, finding(report, check)))

    def test_error_disclosure_is_detected_without_copying_the_path(self):
        def answer(body):
            if str(body.get("model", "")).startswith("claude-") and "0" in str(body.get("model")):
                return 400, {"type": "error", "error": {"type": "invalid_request_error",
                                                        "message": "Traceback at /root/private/project.py"}}
            return message()

        cfg = build("https://relay.example", KEY, security=True)
        report = run_audit(cfg, client=SimClient(Scripted(answer)), seed=2, sleep=lambda s: None)
        row = finding(report, "security_error_leak")
        self.assertEqual(row["result"], "warn")
        self.assertNotIn("/root/private/project.py", json.dumps(row))

    def test_fingerprint_samples_are_bounded_and_reported_as_info(self):
        report = audit(config={"fingerprint_samples": 2})
        row = finding(report, "behavior_fingerprint")
        self.assertEqual(row["result"], "info")
        self.assertEqual(row["observed"]["samples_per_question"], 2)
        self.assertEqual(len(row["evidence"]), 12)

    def test_second_key_adds_three_checks_without_sharing_the_primary_secret(self):
        other = "sk-other-secret-2"
        report = audit(config={"other_key": other})
        for check in ("key_model_consistency", "key_input_consistency", "cache_isolation"):
            self.assertIn(finding(report, check)["result"], ("pass", "warn", "unknown"))
        self.assertNotIn(other, json.dumps(report))
        self.assertGreaterEqual(report["requests"]["sent"], 21)

    def test_repeat_keeps_the_worst_result_and_counts_all_requests(self):
        report = audit({"ignore_stop": True}, config={"repeat": 2, "repeat_delay": 0})
        self.assertEqual(len(report["rounds"]), 2)
        self.assertEqual(finding(report, "stop_sequence")["result"], "warn")
        self.assertEqual(report["requests"]["sent"], 44)
        self.assertEqual(violations(report, SCHEMA), [])
        json.dumps(report)
        self.assertIn("2/2 轮", finding(report, "stop_sequence")["detail"])
        exchange_ids = [e["id"] for e in report["exchanges"]]
        self.assertEqual(len(exchange_ids), len(set(exchange_ids)))
        known = set(exchange_ids)
        for row in report["findings"]:
            self.assertLessEqual(set(row["evidence"]), known, row["id"])

    def test_balance_needs_both_sides_and_never_proves_fraud(self):
        partial = audit(config={"balance_before": 100})
        self.assertFalse(partial["balance_reconciliation"]["complete"])
        full = audit(config={"balance_before": 100, "balance_after": 99.25, "balance_currency": "CNY"})
        self.assertEqual(full["balance_reconciliation"]["spent"], 0.75)
        self.assertIn("不能单独证明", full["balance_reconciliation"]["note"])

    def test_context_length_is_configurable(self):
        cfg = build("https://relay.example", KEY, mode="deep", context_tokens=10_000)
        self.assertEqual(cfg.context_tokens, 10_000)
        with self.assertRaises(ValueError):
            build("https://relay.example", KEY, context_tokens=10)
        with self.assertRaises(ValueError):
            build("https://relay.example", KEY, fingerprint_samples=99)
        with self.assertRaises(ValueError):
            build("https://relay.example", KEY, pace_s=-1)
        with self.assertRaises(ValueError):
            build("https://relay.example", KEY, request_cap=0)

    def test_request_cap_is_a_hard_limit(self):
        report = audit(config={"request_cap": 4})
        self.assertEqual(report["requests"]["sent"], 4)
        self.assertEqual(report["requests"]["cap"], 4)
        self.assertTrue(report["stopped_early"])


class OfficialReference(unittest.TestCase):
    def test_key_is_not_sent_to_relay_and_only_count_endpoint_is_used(self):
        calls = []

        class Official:
            def path(self, path):
                return path

            def post(self, path, headers, body, max_seconds=None):
                calls.append((path, headers, json.loads(body)))
                from relayaudit.http import Response
                return Response(200, {}, json.dumps({"input_tokens": 1234}).encode(), 1, 1)

        report = audit(config={"official_key": "sk-official-secret-3"}, official_client=Official())
        self.assertEqual(calls[0][0], "/v1/messages/count_tokens")
        self.assertEqual(calls[0][1]["x-api-key"], "sk-official-secret-3")
        self.assertNotIn("sk-official-secret-3", json.dumps(report))
        self.assertTrue(report["official_reference"]["counts"])
        self.assertEqual(violations(report, SCHEMA), [])
        json.dumps(report)
        self.assertEqual(finding(report, "input_tokens")["basis"], "official")
        for exchange in report["exchanges"]:
            self.assertNotEqual(exchange["request"]["headers"].get("x-api-key"), "sk-official-secret-3")


if __name__ == "__main__":
    unittest.main()
