"""Deep mode: an honest relay stays clean, each fault is caught by its own
check, and the run stops before it does harm."""

import json
import random
import tempfile
import unittest
from pathlib import Path

from relayaudit import material
from relayaudit.budget import BudgetExceeded, RequestBudget
from relayaudit.catalog import CHECKS, planned
from relayaudit.models import PROFILES
from relayaudit.probes import sampling
from relayaudit.probes.attempt import Attempt, attempt_one, no, yes
from relayaudit.prompts import BUILTIN, OPTIONAL, REQUIRED, PromptBank, PromptBankError
from relayaudit.report import render_markdown, render_text
from relayaudit.runner import FAMILIES
from relayaudit.session import Session
from relayaudit.sim import HIDDEN, SimClient
from relayaudit.sim_upstream import read_digits
from relayaudit.transcript import Transcript
from support import Scripted, anomalies, audit, context, finding, message
from test_audit import SCHEMA, violations


def deep(faults=None, **kw):
    return audit(faults, mode="deep", **kw)


class Honest(unittest.TestCase):
    def test_no_model_gets_an_anomaly(self):
        for model in PROFILES:
            for official in (True, False):
                with self.subTest(model=model, official=official):
                    report = deep(model=model, official=official)
                    self.assertEqual(anomalies(report), set())
                    self.assertEqual(violations(report, SCHEMA), [])
                    self.assertIsNone(report["stopped_early"])
                    for f in report["findings"]:
                        self.assertNotIn("处理不了", f["detail"], f["id"])
                        self.assertNotIn("这次没有得到结果", f["detail"], f["id"])

    def test_the_number_of_checks_we_announce_is_the_number_we_run(self):
        for official in (True, False):
            report = deep(official=official)
            ran = sum(f["verdict"] != "skipped" for f in report["findings"])
            self.assertEqual(ran, planned("deep", official))

    def test_every_check_has_one_owner(self):
        owned = [c for *_, checks in FAMILIES.values() for c in checks]
        self.assertEqual(len(owned), len(set(owned)))
        self.assertEqual(set(CHECKS) - set(owned),
                         {"latency", "transient_errors", "model_echo", "reply_extras", "cache_unmarked"})


class Caught(unittest.TestCase):
    def check(self, faults, expected, **kw):
        found = anomalies(deep(faults, **kw))
        self.assertLessEqual(set(expected), found, found)
        return found

    def test_a_model_swapped_now_and_then(self):
        f = finding(deep({"swap_model": "claude-sonnet-4-6", "swap_every": 3}), "signature_samples")
        self.assertEqual((f["verdict"], f["severity"]), ("anomaly", "critical"))
        self.assertGreater(f["observed"]["genuine"], f["observed"]["other_model"])

    def test_thinking_turned_down(self):
        self.check({"flat_effort": True}, {"effort_levels"})
        self.assertNotIn("effort_levels", anomalies(deep({"flat_effort": True}, official=False)))

    def test_long_input_cut_short(self):
        self.check({"keep_words": 8000}, {"long_context"})
        self.check({"keep_words": 8000}, {"long_context"}, official=False)

    def test_an_account_pool(self):
        self.check({"accounts": 3}, {"cache_multiturn"})

    def test_a_relay_that_sends_the_last_message_only(self):
        self.check({"forget": True}, {"history"})

    def test_injection_and_the_counter_disagree_only_where_they_should(self):
        self.assertNotIn("token_shapes", self.check({"inject_system": HIDDEN}, {"hidden_content"}))


class MissingFeatures(unittest.TestCase):
    def test_a_gap_is_not_fraud(self):
        report = deep({"no_builtin_tools": True, "no_media": True})
        self.assertEqual(anomalies(report), {"web_search", "image_base64", "pdf_base64"})
        self.assertEqual(report["headline"]["verdict"], "clean")
        features = next(d for d in report["dimensions"] if d["id"] == "features")
        self.assertEqual((features["status"], features["text"]), ("gaps", "看不了图等 3 项"))
        self.assertIn("[用不了]", render_text(report))
        self.assertIn("## 用不了的官方功能", render_markdown(report))
        self.assertNotIn("## 问题", render_markdown(report))

    def test_without_an_official_key_only_clear_refusals_count(self):
        report = deep({"no_builtin_tools": True, "no_media": True}, official=False)
        self.assertEqual(anomalies(report), {"image_base64", "pdf_base64"})
        self.assertEqual(finding(report, "web_search")["verdict"], "unknown")

    def test_a_feature_the_vendor_also_refuses_is_not_held_against_the_relay(self):
        refuse = Scripted(lambda body: (400, {"type": "error", "error": {"message": "no longer supported"}}))
        attempt = Attempt("web_search", "x", {"model": "m", "messages": []}, lambda reply: yes("ok"))
        self.assertEqual(attempt_one(context(refuse, official=refuse), attempt).verdict, "unknown")
        works = Scripted(lambda body: message())
        self.assertEqual(attempt_one(context(refuse, official=works), attempt).verdict, "anomaly")

    def test_a_failure_the_model_also_shows_on_the_official_api_is_not_an_anomaly(self):
        works = Scripted(lambda body: message())
        attempt = Attempt("image_base64", "x", {"model": "m", "messages": []}, lambda reply: no("no number"))
        self.assertEqual(attempt_one(context(works, official=works), attempt).verdict, "unknown")
        self.assertEqual(attempt_one(context(works), attempt).verdict, "unknown")

    def test_an_outage_is_not_a_missing_feature(self):
        attempt = Attempt("web_search", "x", {"model": "m", "messages": []}, lambda reply: yes("ok"))
        for status in (0, 401, 402, 429, 500, 529):
            down = Scripted(lambda body: (status, {"type": "error", "error": {"message": "busy"}}))
            self.assertEqual(attempt_one(context(down), attempt).verdict, "unknown", status)


class StopsEarly(unittest.TestCase):
    def test_a_locked_key(self):
        report = deep({"hold_after": 12})
        self.assertLessEqual(report["requests"]["target"], 18)
        self.assertIn("停用了这把 Key", report["stopped_early"])
        self.assertEqual(report["headline"]["verdict"], "unverified")
        self.assertEqual(report["headline"]["title"], "没有测完")
        self.assertEqual(anomalies(report), set())
        self.assertEqual(violations(report, SCHEMA), [])

    def test_a_real_anomaly_still_leads(self):
        report = deep({"hold_after": 12, "inject_system": HIDDEN})
        self.assertEqual(report["headline"]["verdict"], "anomaly")
        self.assertIn("没有测完", report["headline"]["summary"])

    def test_one_forbidden_feature_does_not_end_the_run(self):
        def answer(body):
            return (403, {"type": "error", "error": {"message": "not for this key"}}) if body.get("tools") else message()
        report = audit(target=SimClient(Scripted(answer)), mode="deep")
        self.assertIsNone(report["stopped_early"])

    def test_one_sentence_for_every_question(self):
        """A relay that spots the test and never asks a model has not failed
        at anything we asked: say so, and stop asking."""
        stock = "Sorry, please ask about something else."
        for mode in ("standard", "deep"):
            for official in (True, False):
                for seed in range(1, 6):
                    report = audit({"stock_answer": stock}, mode=mode, official=official, seed=seed)
                    self.assertLessEqual(report["requests"]["target"], 7)
                    self.assertEqual(anomalies(report), set())
                    self.assertIn("自动回复", report["headline"]["title"])
                    self.assertEqual(report["headline"]["verdict"], "unverified")
                    self.assertNotIn(stock, json.dumps(report["headline"], ensure_ascii=False))
                    self.assertEqual(violations(report, SCHEMA), [])
                    for f in report["findings"]:
                        self.assertNotIn("处理不了", f["detail"], f["id"])
                        if f["verdict"] == "pass":
                            self.assertIn(f["id"], ("unknown_model", "long_context"))

    def test_the_same_answer_to_the_same_question_is_normal(self):
        client = SimClient(Scripted(lambda body: message("Thursday.")))
        session = Session("target", client, "sk-x", RequestBudget(60, 600), Transcript(), sleep=lambda s: None)
        for number in range(9):
            text = f"Parcel PKG-{number}AB is {number} days late, what day is it?"
            session.messages({"messages": [{"role": "user", "content": text}]}, "x")
        self.assertEqual(session.canned, set())
        for text in ("And tomorrow?", [{"type": "text", "text": "And after that?"}]):
            session.messages({"messages": [{"role": "user", "content": text}]}, "x")
        self.assertEqual(len(session.canned), 11)

    def test_repeated_refusals(self):
        calls = iter(range(10**6))
        report = audit(target=SimClient(Scripted(
            lambda body: message() if next(calls) == 0 else message("", stop="refusal"))), mode="deep")
        self.assertIn("安全检查", report["stopped_early"])
        self.assertLessEqual(report["requests"]["target"], 4)


class Pace(unittest.TestCase):
    def session(self, answer, slept, headers=None):
        client = SimClient(Scripted(answer))
        if headers:
            post = client.post

            def with_headers(*args, **kw):
                response = post(*args, **kw)
                response.headers.update(headers)
                return response
            client.post = with_headers
        budget = RequestBudget(60, 6000)
        return Session("target", client, "sk-x", budget, Transcript(), sleep=slept.append, pace=1.0), budget

    def test_a_gap_follows_every_reply(self):
        slept = []
        session, _ = self.session(lambda body: message(), slept)
        for _ in range(6):
            session.messages({"model": "m"}, "x")
        self.assertEqual(slept, [1.0] * 5)

    def test_a_busy_relay_gets_more_time_and_then_peace(self):
        slept = []
        session, budget = self.session(lambda body: (429, {"error": {"message": "slow down"}}), slept)
        session.messages({"model": "m"}, "x")
        self.assertGreaterEqual(sum(slept), 10)
        self.assertGreater(session._pace, 1)
        with self.assertRaises(BudgetExceeded):
            for _ in range(5):
                session.messages({"model": "m"}, "x")
        self.assertEqual(budget.target_calls, 3)

    def test_a_long_retry_after_ends_the_run(self):
        slept = []
        session, budget = self.session(lambda body: (429, {}), slept, {"retry-after": "3600"})
        session.messages({"model": "m"}, "x")
        self.assertIn("3600", budget.halted)
        self.assertEqual(budget.target_calls, 1)

    def test_a_failure_that_was_asked_for_is_not_repeated(self):
        session, budget = self.session(lambda body: (503, {}), [])
        session.messages({"model": "m"}, "x", once=True)
        self.assertEqual((budget.target_calls, budget.failures), (1, 0))


class Material(unittest.TestCase):
    def test_picture_and_pdf(self):
        self.assertEqual(read_digits(material.digits_png("9876543210")), "9876543210")
        self.assertIn(b"Document number: DOC-1", material.text_pdf(["Document number: DOC-1"]))

    def test_ledger_length(self):
        for words in (200, 5000):
            size = len(material.ledger(random.Random(1), words, "T").split())
            self.assertTrue(words <= size <= words + 40, size)

    def test_bound(self):
        self.assertEqual([sampling.bound(n) for n in (6, 10, 30)], [39, 26, 10])


class PrivateBank(unittest.TestCase):
    def load(self, data):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bank.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            return PromptBank.from_file(path)

    def test_optional_questions_are_checked_when_given(self):
        old = {k: BUILTIN[k] for k in REQUIRED}
        bank = self.load(old)
        for key in OPTIONAL:
            self.assertEqual(bank.templates[key], BUILTIN[key])
        with self.assertRaises(PromptBankError):
            self.load({**old, "records": ["Which labels are they?"]})


if __name__ == "__main__":
    unittest.main()
