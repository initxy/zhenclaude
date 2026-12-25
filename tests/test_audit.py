"""Whole runs against the simulator: an honest relay stays clean, and each
fault is caught by the check that is meant to catch it, and by no other."""

import json
import re
import threading
import unittest
from pathlib import Path

from relayaudit.catalog import CHECKS, DIMENSIONS, NUMBERS, planned
from relayaudit.config import MODES, PLANNED_REQUESTS
from relayaudit.http import Response
from relayaudit.models import PROFILES
from relayaudit.report import RESULT_NAMES, render_markdown, render_text
from relayaudit.runner import FAMILIES
from relayaudit.sim import GREETING, HIDDEN, SimClient, SimRelay, SimUpstream
from support import KEY, Scripted, audit, finding, message, problems, results

SCHEMA = json.loads((Path(__file__).parent.parent / "docs" / "report-v2.schema.json").read_text())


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
    def test_every_model_in_every_mode(self):
        """No problem, and nothing left open that could have been decided."""
        for mode in MODES:
            for model in PROFILES:
                with self.subTest(model=model, mode=mode):
                    report = audit(model=model, mode=mode)
                    odd = {i: r for i, r in results(report).items() if r not in ("pass", "info", "skipped")}
                    self.assertEqual(odd, {})
                    self.assertEqual(report["headline"]["verdict"], "clean")
                    self.assertIsNone(report["stopped_early"])
                    self.assertEqual(violations(report, SCHEMA), [])

    def test_the_number_of_checks_we_announce_is_the_number_we_run(self):
        for mode in MODES:
            self.assertEqual(sum(r != "skipped" for r in results(audit(mode=mode)).values()), planned(mode))

    def test_the_standard_mode_leaves_the_rest_to_the_deep_one(self):
        ran = {i for i, r in results(audit()).items() if r != "skipped"}
        self.assertEqual(ran, {c.id for c in CHECKS.values() if c.level == "standard"})

    def test_a_result_does_not_depend_on_the_wording(self):
        first = results(audit(seed=1, mode="deep"))
        for seed in range(2, 12):
            self.assertEqual(results(audit(seed=seed, mode="deep")), first)


# (what the relay does, what the standard mode finds, what the deep mode finds beside it)
FAULTS = (
    ({"inject_system": HIDDEN}, {"hidden_content"}, set()),
    ({"inject_system": HIDDEN, "greets_by_itself": True}, {"hidden_content"}, set()),
    ({"fold_system": True}, {"system_prompt"}, set()),
    ({"forge_signature": True}, {"signature_tamper"}, set()),
    ({"strip_thinking": True}, {"signature_tamper"}, set()),
    ({"old_signatures": 1}, {"thinking_roundtrip"}, set()),
    ({"old_signatures": 500}, {"thinking_roundtrip"}, set()),
    ({"swap_model": "claude-opus-5"}, {"signature_binding", "model_binding", "param_rule"}, set()),
    ({"swap_model": "claude-opus-4-8"}, {"signature_binding", "model_binding", "param_rule"}, set()),
    ({"swap_model": "claude-sonnet-4-6"}, {"signature_binding", "model_binding", "param_rule", "input_tokens", "output_tokens"}, set()),
    ({"fallback_model": "claude-haiku-4-5"}, {"unknown_model"}, set()),
    ({"calls_itself": "Kiro, an assistant"}, {"self_report"}, set()),
    ({"foreign_ids": 1}, {"message_id"}, set()),
    ({"foreign_ids": 5}, {"message_id"}, set()),
    ({"accounts": 3}, {"cache_read", "thinking_roundtrip"}, {"cache_multiturn"}),
    ({"replay_responses": True}, {"cache_read", "fresh_reply"}, {"cache_multiturn"}),
    ({"advert": "https://cheap.example"}, {"reply_extras"}, set()),
    ({"inflate": 1.1}, {"input_tokens"}, set()),
    ({"inflate": 0.8}, {"input_tokens"}, set()),
    ({"inflate_cache": 1.3}, {"input_tokens"}, set()),
    ({"inflate_output": 1.3}, {"output_tokens", "max_tokens"}, set()),
    ({"auto_cache": True}, {"cache_unrequested"}, set()),
    ({"force_1h": True}, {"cache_ttl"}, set()),
    ({"lose_chunks": True}, {"sse_events"}, set()),
    ({"equal_chunks": True}, {"stream_timing"}, set()),
    ({"rename_tools": True}, {"tool_call", "parallel_tools"}, set()),
    ({"least_output": 1024}, {"max_tokens"}, set()),
    ({"plain_errors": True}, {"error_format"}, set()),
    ({"flat_effort": True}, set(), {"effort"}),
    ({"ignore_stop": True}, {"stop_sequence"}, set()),
    ({"ignore_tool_choice_none": True}, {"tool_choice_none"}, set()),
    ({"strip_output_config": True}, {"structured_output"}, set()),
    ({"wrong_quality": True}, set(), {"quality_canary"}),
    ({"nonstream_inflate": 1.5}, {"stream_nonstream"}, set()),
    ({"keep_words": 20_000}, set(), {"long_context"}),
    ({"forget": True}, {"signature_tamper", "tool_call", "parallel_tools"}, {"history"}),
    ({"no_media": True}, set(), {"image_base64", "pdf_base64"}),
    ({"no_builtin_tools": True}, set(), {"web_search"}),
    ({"ignore_system": True}, {"input_tokens", "cache_read"}, {"cache_multiturn"}),
)
MEASURED_ONLY = {"ttfb", "throughput", "success_rate"}
OPT_IN = {"security_prompt_extraction", "security_indirect_injection", "security_tool_result",
          "security_error_leak", "behavior_fingerprint", "key_model_consistency",
          "key_input_consistency", "cache_isolation", "tokenizer_families"}


class Faults(unittest.TestCase):
    def test_each_is_found_by_its_own_check_and_by_no_other(self):
        for options, standard, more in FAULTS:
            for mode, expected in (("standard", standard), ("deep", standard | more)):
                with self.subTest(options=options, mode=mode):
                    report = audit(options, mode=mode)
                    self.assertEqual(problems(report), expected)
                    self.assertEqual(violations(report, SCHEMA), [])

    def test_every_check_that_judges_has_a_fault_that_it_finds(self):
        """model_echo is the exception: test_probes gives it a reply with another name."""
        found = set().union(*(standard | more for _, standard, more in FAULTS))
        self.assertEqual(set(CHECKS) - MEASURED_ONLY - OPT_IN - {"behavior_fingerprint"} - found, {"model_echo"})

    def test_one_injected_prompt_is_one_problem(self):
        report = audit({"inject_system": HIDDEN}, mode="deep")
        self.assertIn("Claude Code", finding(report, "hidden_content")["detail"])
        self.assertEqual(report["headline"]["title"], "1 项不通过")
        self.assertIn("隐藏内容", report["headline"]["summary"])
        self.assertIn("已扣除固定附加", finding(report, "input_tokens")["detail"])

    def test_no_request_is_a_bare_greeting(self):
        for e in audit(mode="deep")["exchanges"]:
            last = e["request"]["body"]["messages"][-1]["content"]
            text = last if isinstance(last, str) else " ".join(b.get("text", "") for b in last)
            self.assertIsNone(GREETING.fullmatch(text) if text else None, e["purpose"])

    def test_a_cheaper_model_needs_two_signs_to_be_called_one(self):
        for model, real in (("claude-opus-5-6", "claude-opus-5"), ("claude-opus-5-5", "claude-sonnet-4-6"),
                            ("claude-fable-5-2", "claude-opus-5-5"), ("claude-sonnet-5-5", "claude-haiku-4-5")):
            with self.subTest(model=model, real=real):
                found = finding(audit({"swap_model": real}, model=model), "model_binding")
                self.assertEqual((found["result"], found["severity"]), ("fail", "critical"), found["detail"])
                self.assertIn("同样不符", found["detail"])

    def test_an_account_bound_substitute_stays_undecided(self):
        """Known limit: a Sonnet 5.5 block is itself account-bound, so the
        reader may report the account instead of the model."""
        self.assertIn(finding(audit({"swap_model": "claude-sonnet-5-5"}), "model_binding")["result"], ("unknown", "warn", "fail"))

    def test_nothing_is_said_about_a_block_that_never_arrived(self):
        for options in ({"strip_thinking": True}, {"forge_signature": True}):
            got = results(audit(options))
            self.assertEqual({got[c] for c in ("signature_binding", "model_binding", "thinking_roundtrip")}, {"unknown"})

    def test_a_missing_feature_is_not_fraud(self):
        report = audit({"no_builtin_tools": True, "no_media": True}, mode="deep")
        self.assertEqual(report["headline"]["verdict"], "clean")
        features = next(d for d in report["dimensions"] if d["id"] == "features")
        self.assertEqual((features["status"], features["counts"]["gap"]), ("gap", 3))
        self.assertIn("不支持", render_text(report))

    def test_small_faults_do_not_become_a_serious_headline(self):
        report = audit({"equal_chunks": True, "plain_errors": True})
        self.assertEqual((report["headline"]["verdict"], report["headline"]["title"]), ("minor", "2 项警告"))


class GoesEasyOnTheRelay(unittest.TestCase):
    def watched(self, **kw):
        """An audit, and the most requests that were ever open at once."""
        client, state = SimClient(SimRelay(SimUpstream(1))), {"open": 0, "peak": 0}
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
                with self.subTest(mode=mode, model=model):
                    report, peak = self.watched(mode=mode, model=model)
                    self.assertEqual(peak, 1)
                    self.assertLessEqual(report["requests"]["sent"], PLANNED_REQUESTS[mode])

    def test_few_requests_are_meant_to_fail(self):
        for mode, most in (("standard", 3), ("deep", 4)):
            errors = [e for e in audit(mode=mode)["exchanges"] if e["response"]["status"] >= 400]
            self.assertLessEqual(len(errors), most)

    def test_a_relay_that_is_overloaded_is_left_alone(self):
        for mode in MODES:
            report = audit({"busy_after": 4}, mode=mode)
            self.assertLessEqual(report["requests"]["sent"], 8)
            self.assertIn("限流", report["stopped_early"])
            self.assertEqual(report["headline"]["verdict"], "unverified")
            self.assertEqual(problems(report), set())
            # What the run did not get to is not counted as undecided.
            self.assertEqual({d["id"]: d["status"] for d in report["dimensions"]}["performance"], "info")
            for row in report["findings"]:
                self.assertTrue(row["result"] != "unknown" or row["evidence"], row["id"])


COLLOQUIAL = re.compile(r"偷|小白|塞|假装|悄悄|看不出来|说不准|对不上|没测成|怎么办|是不是|有没有|多半|老是|搞|挺|呀|哦|啦|！|真假|用不了|你的|我们|就停下")
COMPARISON = re.compile(r"已在官方 API 逐项验证|官方逐项核对")


class Wording(unittest.TestCase):
    """Reports are handed on, so they read like test reports."""

    def texts(self):
        for c in CHECKS.values():
            yield from (c.title, c.standard, c.method, c.problem, c.advice)
        for _, name, about in DIMENSIONS:
            yield from (name, about)
        for options in ("honest", "messy", "forged", "swapped", "pooled", {"stock_answer": "Sorry."}, {"busy_after": 4}, {"hold_after": 6}):
            for mode in MODES:
                report = audit(options, mode=mode)
                yield from (render_text(report), render_markdown(report))
                yield from (e["purpose"] for e in report["exchanges"])

    def test_no_small_talk_and_no_comparison_with_the_vendor(self):
        for text in self.texts():
            for pattern in (COLLOQUIAL, COMPARISON):
                found = pattern.search(text)
                self.assertIsNone(found, found and text[max(0, found.start() - 30):found.end() + 30])

    def test_a_row_says_what_was_measured_against_what(self):
        for c in CHECKS.values():
            self.assertLessEqual(len(c.title), 10, c.title)
            self.assertLessEqual(len(c.standard), 36, c.standard)
            self.assertLessEqual(len(c.problem), 16, c.problem)
            if c.id not in MEASURED_ONLY:
                self.assertTrue(c.problem and c.advice, c.id)


class ReportContract(unittest.TestCase):
    def test_every_check_appears_once_and_every_problem_has_evidence(self):
        for faults in ("honest", "messy", "forged", "swapped"):
            report = audit(faults, mode="deep")
            self.assertEqual([f["id"] for f in report["findings"]], list(CHECKS))
            known = {e["id"] for e in report["exchanges"]}
            for f in report["findings"]:
                self.assertLessEqual(set(f["evidence"]), known)
                if f["id"] in problems(report):
                    self.assertTrue(f["evidence"] and f["advice"] and f["problem"] and f["detail"], f["id"])

    def test_items_are_numbered_by_category(self):
        report = audit()
        self.assertEqual([d["number"] for d in report["dimensions"]], list("123456"))
        self.assertEqual((NUMBERS["signature_tamper"], NUMBERS["success_rate"]), ("1.1", "6.3"))
        for f in report["findings"]:
            group = next(d for d in report["dimensions"] if d["id"] == f["dimension"])
            self.assertTrue(f["number"].startswith(group["number"] + "."), f["id"])

    def test_every_check_has_one_owner(self):
        owned = [c for *_, checks in FAMILIES.values() for c in checks]
        self.assertEqual(len(owned), len(set(owned)))
        self.assertEqual(set(CHECKS) - set(owned), {
            "model_echo", "message_id", "reply_extras", "error_format", "input_tokens", "cache_unrequested", "cache_ttl",
            "security_error_leak", "key_model_consistency", "key_input_consistency", "cache_isolation",
            *MEASURED_ONLY})

    def test_text_and_markdown_name_every_problem_with_its_standard(self):
        report = audit("messy", mode="deep")
        for text in (render_text(report), render_markdown(report)):
            for f in report["findings"]:
                self.assertIn(f["title"], text)
                if f["id"] in problems(report):
                    self.assertIn(f["number"], text)
                    self.assertIn(f["standard"], text)
                    self.assertIn(RESULT_NAMES[f["result"]], text)

    def test_keys_never_reach_the_report(self):
        def echo(body):
            return 200, {**message(f"your key is {KEY}")[1]}
        for report in (audit("messy"), audit(target=SimClient(Scripted(echo)))):
            self.assertNotIn(KEY, json.dumps(report) + render_text(report) + render_markdown(report))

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
        self.assertEqual(report["requests"]["sent"], 1)
        self.assertEqual(report["headline"]["verdict"], "unreachable")
        self.assertEqual(violations(report, SCHEMA), [])

    def test_cancel(self):
        cancel = threading.Event()

        def stop_after_three(state):
            if state["requests"] >= 3:
                cancel.set()
        report = audit(on_progress=stop_after_three, cancel=cancel)
        self.assertEqual(report["aborted"]["code"], "cancelled")
        self.assertLessEqual(report["requests"]["sent"], 3)

    def test_hostile_shapes_do_not_crash_the_run(self):
        shapes = [
            {"content": "not a list"}, {"content": [None, 3, {"type": "thinking", "signature": "x"}]},
            {"usage": "lots"}, {"usage": {"input_tokens": "ten", "output_tokens": None}}, {"model": 7, "id": 9},
            {"stop_reason": {"a": 1}}, {"input_transformations": "none"}, {"usage": {"input_tokens": 5, "cache_creation": 3}},
        ]
        for shape in shapes:
            for mode in MODES:
                with self.subTest(shape=shape, mode=mode):
                    calls = iter(range(10**6))

                    class Raw(SimClient):
                        def post(self, path, headers, body, max_seconds=None):
                            data = message()[1] if next(calls) == 0 else {**message()[1], **shape}
                            return Response(200, {"content-type": "application/json"}, json.dumps(data).encode(), 1, 2)
                    report = audit(target=Raw(None), mode=mode)
                    self.assertIsNone(report["aborted"])
                    self.assertEqual(violations(report, SCHEMA), [])
                    for f in report["findings"]:
                        self.assertNotIn("无法解析", f["detail"], f["id"])

    def test_family_order_varies_between_runs(self):
        orders = {tuple(e["purpose"] for e in audit(seed=s)["exchanges"]) for s in range(6)}
        self.assertGreater(len(orders), 1)


if __name__ == "__main__":
    unittest.main()
