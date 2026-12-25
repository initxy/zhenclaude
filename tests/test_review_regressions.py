"""Regressions from the independent review of the expanded audit."""

import json
import unittest

from relayaudit.config import build
from relayaudit.http import Response
from relayaudit.probes import billing, outputs, protocol, tools
from relayaudit.runner import _merge_rounds, run_audit
from relayaudit.session import Reply
from relayaudit.sim import SimClient, SimRelay, SimUpstream
from relayaudit.sse import assemble
from support import KEY, Scripted, audit, context, finding, message


class BudgetAndInterruptions(unittest.TestCase):
    def test_second_key_exhausting_the_cap_still_produces_a_report(self):
        report = audit(config={"other_key": "sk-other-secret-2", "request_cap": 23})
        self.assertEqual(report["requests"]["sent"], 23)
        self.assertIsNotNone(report["findings"])
        self.assertTrue(report["stopped_early"])

    def test_later_aborted_round_does_not_end_clean(self):
        relay, calls = SimRelay(SimUpstream(1)), {"n": 0}

        def answer(body):
            calls["n"] += 1
            if calls["n"] >= 23:
                return 401, {"type": "error", "error": {"type": "authentication_error", "message": "bad key"}}
            return relay.handle("/v1/messages", {}, body)

        report = audit(target=SimClient(Scripted(answer)), config={"repeat": 2, "repeat_delay": 0})
        self.assertEqual(report["headline"]["verdict"], "unreachable")
        self.assertEqual(report["aborted"]["code"], "auth")

    def test_cancel_between_rounds_updates_the_single_report_headline(self):
        import threading
        cancel = threading.Event()

        def stop(state):
            if state["requests"] >= 22:
                cancel.set()

        report = audit(config={"repeat": 2, "repeat_delay": 60}, cancel=cancel, on_progress=stop)
        self.assertEqual(report["aborted"]["code"], "cancelled")
        self.assertEqual(report["headline"]["verdict"], "unreachable")


class StreamingAndOutputs(unittest.TestCase):
    def test_non_list_sse_index_does_not_crash_assembly(self):
        event = {"type": "content_block_delta", "index": [], "delta": {"type": "text_delta", "text": "x"}}
        _, problems = assemble([event])
        self.assertTrue(problems)

    def test_truncated_stream_is_unknown_not_a_major_rewrite(self):
        reply = Reply("T1", 200, {}, message("1 2 3")[1], events=[{"type": "message_start"}],
                      problems=["missing"], response=Response(200, {}, b"", 1, 1, truncated=True))
        row = protocol._events(reply)
        self.assertEqual(row.verdict.value, "unknown")

    def test_refusal_and_max_tokens_are_not_schema_violations(self):
        for stop, text in (("refusal", "I cannot help"), ("max_tokens", '{"product": 1,')):
            with self.subTest(stop=stop):
                def answer(body):
                    if body.get("output_config", {}).get("format"):
                        return message(text, stop=stop)
                    return message("ALPHA")
                rows = {f.check: f for f in outputs.run(context(Scripted(answer)))}
                self.assertEqual(rows["structured_output"].verdict.value, "unknown")

    def test_tool_none_refusal_is_not_a_pass(self):
        ctx = context(Scripted(lambda body: message("", stop="refusal")))
        row = tools._choice_none(ctx)
        self.assertEqual(row.verdict.value, "unknown")


class ToolPairing(unittest.TestCase):
    def test_parallel_results_follow_each_call_own_ticket(self):
        calls_by_id = {}

        def answer(body):
            results = [b for m in body["messages"] if isinstance(m.get("content"), list)
                       for b in m["content"] if b.get("type") == "tool_result"]
            if results:
                for result in results:
                    ticket = json.loads(result["content"])["ticket"]
                    self.assertEqual(calls_by_id[result["tool_use_id"]], ticket)
                return message(" ".join(json.loads(r["content"])["status"] for r in results))
            if "both shipments" not in json.dumps(body):
                return message()
            tickets = sorted({t for m in body["messages"] for t in __import__("re").findall(r"TK-\w+", str(m))})
            if len(tickets) < 2:
                return message()
            content = []
            for ticket in reversed(tickets[:2]):
                call_id = "toolu_" + ticket[-5:].lower()
                calls_by_id[call_id] = ticket
                content.append({"type": "tool_use", "id": call_id, "name": body["tools"][-1]["name"],
                                "input": {"ticket": ticket}})
            return 200, message(stop="tool_use", content=content)[1]

        row = tools._parallel(context(Scripted(answer)))
        self.assertEqual(row.verdict.value, "pass", row.detail)


class UsageAndEvidence(unittest.TestCase):
    def test_missing_system_follow_through_is_unknown_even_with_cache_misses(self):
        reply = Reply("T1", 200, {}, message("OK")[1])
        row = billing._system_prompt("SHOP-ABC", [reply], False, [])
        self.assertEqual(row.verdict.value, "unknown")

    def test_a_failed_retry_is_still_scanned_for_internal_paths(self):
        relay, first = SimRelay(SimUpstream(1)), {"done": False}

        def answer(body):
            if not first["done"]:
                first["done"] = True
                return 500, {"type": "error", "error": {"type": "api_error",
                                                        "message": "Traceback /root/private/project.py"}}
            return relay.handle("/v1/messages", {}, body)

        report = audit(target=SimClient(Scripted(answer)), config={"security": True})
        self.assertEqual(finding(report, "security_error_leak")["result"], "warn")

    def test_merge_keeps_critical_and_put_its_evidence_first(self):
        cfg = build("https://relay.example", KEY)
        reports = [audit(seed=1), audit(seed=2)]
        target = next(f for f in reports[0]["findings"] if f["id"] == "signature_binding")
        target.update(result="fail", severity="critical", detail="critical evidence")
        second = next(f for f in reports[1]["findings"] if f["id"] == "signature_binding")
        second.update(result="fail", severity="major", detail="major evidence")
        merged = _merge_rounds(reports, cfg)
        row = next(f for f in merged["findings"] if f["id"] == "signature_binding")
        self.assertEqual(row["severity"], "critical")
        self.assertTrue(row["evidence"][0].startswith("R1-"))

    def test_text_report_includes_optional_balance_and_official_status(self):
        from relayaudit.report import render_text
        report = audit(config={"balance_before": 10, "balance_after": 9})
        text = render_text(report)
        self.assertIn("余额对账", text)
        self.assertIn("检测前后差额 1 units", text)


if __name__ == "__main__":
    unittest.main()
