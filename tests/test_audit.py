"""Whole runs against the simulator: an honest relay stays clean, and each
fault is caught by the check that is meant to catch it."""

import json
import re
import threading
import unittest
from pathlib import Path

from relayaudit.catalog import CHECKS
from relayaudit.config import MODES, planned_requests
from relayaudit.http import Response
from relayaudit.models import PROFILES
from relayaudit.report import render_markdown, render_text
from relayaudit.sim import GREETING, HIDDEN, SimClient, SimRelay, SimUpstream
from support import KEY, OFFICIAL, Scripted, anomalies, audit, finding, message, verdicts

SCHEMA = json.loads((Path(__file__).parent.parent / "docs" / "report-v1.schema.json").read_text())


def violations(value, schema, path="$"):
    """The subset of JSON Schema the report schema uses."""
    kinds = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}
    allowed = schema.get("type")
    if allowed:
        allowed = [allowed] if isinstance(allowed, str) else allowed
        if not any(isinstance(value, kinds[k]) for k in allowed):
            return [f"{path}: {type(value).__name__} is not {allowed}"]
    found = []
    if "const" in schema and value != schema["const"]:
        found.append(f"{path}: {value!r}")
    if "enum" in schema and value not in schema["enum"]:
        found.append(f"{path}: {value!r} not in enum")
    if isinstance(value, dict):
        found += [f"{path}.{k} missing" for k in schema.get("required", []) if k not in value]
        for key, sub in schema.get("properties", {}).items():
            if key in value:
                found += violations(value[key], sub, f"{path}.{key}")
    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value):
            found += violations(item, schema["items"], f"{path}[{i}]")
    return found


class HonestRelay(unittest.TestCase):
    def test_no_model_gets_an_anomaly(self):
        for model in PROFILES:
            for official in (True, False):
                with self.subTest(model=model, official=official):
                    self.assertEqual(anomalies(audit(model=model, official=official)), set())

    def test_verified_run_is_clean_and_unverified_run_says_so(self):
        self.assertEqual(audit()["headline"]["verdict"], "clean")
        report = audit(official=False)
        self.assertEqual(report["headline"]["verdict"], "unverified")
        self.assertEqual(finding(report, "signature_genuine")["verdict"], "skipped")
        self.assertEqual(report["dimensions"][0]["status"], "unknown")

    def test_the_standard_mode_leaves_the_rest_to_the_deep_one(self):
        report = audit()
        ran = {f["id"] for f in report["findings"] if f["detail"] != "深度检测才测"}
        self.assertEqual(ran, {c.id for c in CHECKS.values() if c.level == "standard"})

    def test_a_model_without_an_official_check_is_not_left_undecided_for_nothing(self):
        report = audit(official=False)
        self.assertEqual([f["id"] for f in report["findings"] if f["verdict"] == "unknown"], [])


class Faults(unittest.TestCase):
    def check(self, faults, expected, **kw):
        report = audit(faults, **kw)
        found = anomalies(report)
        self.assertLessEqual(set(expected), found, found)
        self.assertEqual(report["headline"]["verdict"], "anomaly")
        return report

    def test_forged_signature_is_critical(self):
        report = self.check({"forge_signature": True}, ["signature_genuine", "signature_fresh"])
        self.assertEqual(finding(report, "signature_genuine")["severity"], "critical")

    def test_injected_system_prompt_is_one_problem_not_several(self):
        report = self.check({"inject_system": HIDDEN}, ["hidden_content"])
        self.assertEqual(anomalies(report), {"hidden_content"})
        self.assertIn("Claude Code", finding(report, "hidden_content")["detail"])
        self.assertIn("偷偷加了内容", report["headline"]["summary"])

    def test_a_relay_that_greets_by_itself_cannot_hide_behind_it(self):
        """Many answer "hi" without asking a model, some with a clean count."""
        for official in (True, False):
            report = self.check({"inject_system": HIDDEN, "greets_by_itself": True}, ["hidden_content"], official=official)
            self.assertEqual(anomalies(audit({"greets_by_itself": True}, official=official)), set())
            for e in report["exchanges"]:
                last = e["request"]["body"]["messages"][-1]["content"]
                text = last if isinstance(last, str) else " ".join(b.get("text", "") for b in last)
                self.assertIsNone(GREETING.fullmatch(text) if text else None, e["purpose"])

    def test_injection_shows_in_the_signature_where_blocks_are_not_account_bound(self):
        self.check({"inject_system": HIDDEN}, ["context_binding"], model="claude-opus-5-5")

    def test_a_system_prompt_put_into_the_conversation(self):
        report = self.check({"fold_system": True}, ["system_prompt"])
        self.assertEqual(anomalies(report), {"system_prompt"})
        self.assertIn("没有原样送到", report["headline"]["summary"])
        report = audit({"fold_system": True}, official=False)
        self.assertEqual((anomalies(report), report["headline"]["verdict"]), ({"system_prompt"}, "minor"))
        self.assertLessEqual(report["requests"]["target"], 18)

    def test_cheaper_model(self):
        for model, real in (("claude-opus-5-6", "claude-opus-5"), ("claude-opus-5-5", "claude-sonnet-4-6"),
                            ("claude-fable-5-2", "claude-opus-5-5"), ("claude-sonnet-5-5", "claude-haiku-4-5")):
            with self.subTest(model=model, real=real):
                self.check({"swap_model": real}, ["model_witness"], model=model)

    def test_cheaper_model_without_an_official_key_is_only_a_suspicion(self):
        report = audit({"swap_model": "claude-sonnet-4-6"}, official=False)
        self.assertEqual(finding(report, "param_rule")["severity"], "minor")
        self.assertIn(report["headline"]["verdict"], ("minor", "anomaly"))

    def test_account_bound_substitute_stays_undecided(self):
        """Known limit: a Sonnet 5.5 block is itself account-bound, so the
        witness may report the account instead of the model."""
        report = audit({"swap_model": "claude-sonnet-5-5"})
        self.assertEqual(finding(report, "model_witness")["verdict"], "unknown")

    def test_unknown_model_falls_back(self):
        self.check({"fallback_model": "claude-haiku-4-5"}, ["unknown_model"])

    def test_account_pool(self):
        self.check({"accounts": 3}, ["thinking_roundtrip", "cache_read"])

    def test_billing_faults(self):
        self.check({"inflate": 1.5}, ["token_shapes"])
        self.check({"inflate_cache": 1.3}, ["token_shapes"])
        self.check({"auto_cache": True}, ["cache_unmarked"], official=False)
        self.check({"force_1h": True}, ["cache_unmarked"], official=False)

    def test_settings_that_do_nothing(self):
        self.check({"ignore_system": True}, ["system_prompt"])
        self.assertIn("system_prompt", anomalies(audit({"ignore_system": True}, official=False)))
        self.assertIn("max_tokens", anomalies(audit({"least_output": 1024}, official=False)))

    def test_tools_and_replayed_responses(self):
        self.check({"rename_tools": True}, ["tool_call"])
        self.check({"replay_responses": True}, ["fresh_reply"])

    def test_a_model_that_says_it_is_something_else(self):
        report = self.check({"calls_itself": "Kiro, an assistant"}, ["self_report"])
        self.assertIn("Kiro", finding(report, "self_report")["detail"])

    def test_one_old_signature_for_everybody(self):
        for model in ("claude-opus-5-6", "claude-opus-5-5", "claude-haiku-4-5"):
            for official in (True, False):
                with self.subTest(model=model, official=official):
                    self.assertIn("signature_fresh", anomalies(audit({"old_signatures": 1}, model=model,
                                                                     official=official)))

    def test_many_old_signatures(self):
        report = audit({"old_signatures": 500}, official=False)
        self.assertLessEqual({"signature_fresh", "thinking_roundtrip"}, anomalies(report))
        self.assertIn("对不上", finding(report, "signature_fresh")["detail"])

    def test_dropped_thinking_cannot_pass_the_round_trip(self):
        report = self.check({"strip_thinking": True}, ["signature_fresh"])
        self.assertEqual(finding(report, "thinking_roundtrip")["verdict"], "unknown")

    def test_upstreams_mixed_behind_one_name(self):
        self.assertEqual(anomalies(audit({"foreign_ids": 5})), {"model_echo"})

    def test_adverts_in_the_answers(self):
        self.check({"advert": "加群领福利 https://cheap.example/join"}, ["reply_extras"])

    def test_small_faults_do_not_become_a_serious_headline(self):
        for fault in ("lose_chunks", "equal_chunks"):
            report = audit({fault: True, "plain_errors": True})
            self.assertEqual(anomalies(report), {"stream_delivery"})
            self.assertEqual(report["headline"]["verdict"], "minor")


class GoesEasyOnTheRelay(unittest.TestCase):
    def watched(self, faults=None, **kw):
        """An audit, and the most requests that were ever open at once."""
        client, state = SimClient(SimRelay(SimUpstream(1), **(faults or {}))), {"open": 0, "peak": 0}
        post = client.post

        def counted(*args, **more):
            state["open"] += 1
            state["peak"] = max(state["peak"], state["open"])
            try:
                return post(*args, **more)
            finally:
                state["open"] -= 1
        client.post = counted
        return audit(target=client, **kw), state["peak"]

    def test_one_request_at_a_time_and_no_more_than_announced(self):
        for mode in MODES:
            for model in PROFILES:
                for official in (True, False):
                    with self.subTest(mode=mode, model=model, official=official):
                        report, peak = self.watched(mode=mode, model=model, official=official)
                        self.assertEqual(peak, 1)
                        self.assertLessEqual(report["requests"]["target"], planned_requests(mode, official))

    def test_few_requests_are_meant_to_fail(self):
        for mode in MODES:
            errors = [e for e in audit(mode=mode)["exchanges"] if e["side"] == "target" and e["response"]["status"] >= 400]
            self.assertLessEqual(len(errors), 3)

    def test_a_relay_that_is_overloaded_is_left_alone(self):
        for mode in MODES:
            report = audit({"busy_after": 4}, mode=mode)
            self.assertLessEqual(report["requests"]["target"], 8)
            self.assertIn("限流", report["stopped_early"])
            self.assertEqual(report["headline"]["verdict"], "unverified")
            self.assertEqual(anomalies(report), set())


class ReportContract(unittest.TestCase):
    def test_matches_schema(self):
        for faults in ("honest", "messy", "forged"):
            self.assertEqual(violations(audit(faults), SCHEMA), [])

    def test_every_check_appears_once_and_every_anomaly_has_evidence(self):
        report = audit("messy")
        self.assertEqual([f["id"] for f in report["findings"]], list(CHECKS))
        known = {e["id"] for e in report["exchanges"]}
        for f in report["findings"]:
            self.assertLessEqual(set(f["evidence"]), known)
            if f["verdict"] == "anomaly":
                self.assertTrue(f["evidence"], f["id"])
                self.assertTrue(f["advice"], f["id"])
                self.assertTrue(f["problem"], f["id"])

    def test_what_people_read_first_is_short_and_plain(self):
        jargon = re.compile(r"HTTP|SSE|payload|stop_reason|max_tokens|thinking|beta|上游|透传|断点|鉴权", re.I)
        for check in CHECKS.values():
            for text, limit in ((check.title, 12), (check.problem, 14), (check.what, 32)):
                self.assertLessEqual(len(text), limit, text)
                self.assertIsNone(jargon.search(text), text)
        for faults in ("honest", "messy", "forged", "swapped", "pooled"):
            report = audit(faults, mode="deep", model="claude-opus-5-5")
            for text in (report["headline"]["title"], report["headline"]["summary"], *(d["text"] for d in report["dimensions"])):
                self.assertLessEqual(len(text), 60, text)
                self.assertIsNone(jargon.search(text), text)

    def test_keys_never_reach_the_report(self):
        def echo(body):
            return 200, {**message(f"your key is {KEY}")[1]}
        for report in (audit("messy"), audit(target=SimClient(Scripted(echo)))):
            text = json.dumps(report) + render_text(report) + render_markdown(report)
            self.assertNotIn(KEY, text)
            self.assertNotIn(OFFICIAL, text)

    def test_markdown_neutralises_relay_text(self):
        def hostile(body):
            return 200, {**message("x")[1], "model": "a|b<script>`"}
        text = render_markdown(audit(target=SimClient(Scripted(hostile))))
        self.assertNotIn("<script>", text)
        self.assertNotIn("a|b", text)


class Orchestration(unittest.TestCase):
    def test_a_refused_key_stops_after_one_request(self):
        def refuse(body):
            return 401, {"type": "error", "error": {"type": "authentication_error", "message": "bad key"}}
        report = audit(target=SimClient(Scripted(refuse)))
        self.assertEqual(report["aborted"]["code"], "auth")
        self.assertEqual(report["requests"]["target"], 1)
        self.assertEqual(report["headline"]["verdict"], "unreachable")
        self.assertEqual(violations(report, SCHEMA), [])

    def test_cancel(self):
        cancel = threading.Event()

        def stop_after_three(state):
            if state["requests"] >= 3:
                cancel.set()
        report = audit(on_progress=stop_after_three, cancel=cancel)
        self.assertEqual(report["aborted"]["code"], "cancelled")
        self.assertLessEqual(report["requests"]["target"], 3)

    def test_hostile_shapes_do_not_crash_the_run(self):
        shapes = [
            {"content": "not a list"}, {"content": [None, 3, {"type": "thinking", "signature": "x"}]},
            {"usage": "lots"}, {"usage": {"input_tokens": "ten", "output_tokens": None}}, {"model": 7, "id": 9},
            {"stop_reason": {"a": 1}}, {"input_transformations": "none"},
        ]
        for shape in shapes:
            with self.subTest(shape=shape):
                calls = iter(range(10**6))

                class Raw(SimClient):
                    def post(self, path, headers, body, max_seconds=None):
                        data = message()[1] if next(calls) == 0 else {**message()[1], **shape}
                        return Response(200, {"content-type": "application/json"}, json.dumps(data).encode(), 1, 2)
                report = audit(target=Raw(None))
                self.assertIsNone(report["aborted"])
                self.assertEqual(violations(report, SCHEMA), [])
                for f in report["findings"]:
                    self.assertNotIn("处理不了", f["detail"], f["id"])

    def test_family_order_varies_between_runs(self):
        orders = {tuple(e["purpose"] for e in audit(seed=s)["exchanges"]) for s in range(6)}
        self.assertGreater(len(orders), 1)

    def test_verdict_table_is_stable_across_phrasings(self):
        first = verdicts(audit(seed=1))
        for seed in range(2, 12):
            self.assertEqual(verdicts(audit(seed=seed)), first)


if __name__ == "__main__":
    unittest.main()
