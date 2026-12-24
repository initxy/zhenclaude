"""When a run has to stop before it does harm, how fast it goes, and the things
it puts in front of a model."""

import json
import random
import tempfile
import unittest
from pathlib import Path

from relayaudit import material
from relayaudit.baselines import FRAME_TYPICAL, expected_input
from relayaudit.budget import BudgetExceeded, RequestBudget
from relayaudit.config import MODES
from relayaudit.prompts import BUILTIN, OPTIONAL, REQUIRED, PromptBank, PromptBankError
from relayaudit.session import Session
from relayaudit.sim import HIDDEN, SimClient
from relayaudit.sim_upstream import read_digits, tokens
from relayaudit.transcript import Transcript
from support import Scripted, audit, message, problems
from test_audit import SCHEMA, violations


class StopsEarly(unittest.TestCase):
    def test_a_locked_key(self):
        report = audit({"hold_after": 12}, mode="deep")
        self.assertLessEqual(report["requests"]["sent"], 18)
        self.assertIn("Key 失效", report["stopped_early"])
        self.assertEqual(report["headline"]["verdict"], "unverified")
        self.assertEqual(report["headline"]["title"], "检测中断：无访问权限")
        self.assertEqual(problems(report), set())
        self.assertEqual(violations(report, SCHEMA), [])

    def test_a_real_problem_still_leads(self):
        report = audit({"hold_after": 12, "inject_system": HIDDEN}, mode="deep")
        self.assertEqual(report["headline"]["verdict"], "anomaly")
        self.assertIn("检测中断", report["headline"]["summary"])

    def test_one_forbidden_feature_does_not_end_the_run(self):
        def answer(body):
            return (403, {"type": "error", "error": {"message": "not for this key"}}) if body.get("tools") else message()
        report = audit(target=SimClient(Scripted(answer)), mode="deep")
        self.assertIsNone(report["stopped_early"])

    def test_one_sentence_for_every_question(self):
        """A relay that spots the test and never asks a model has not failed
        at anything we asked: say so, and stop asking."""
        stock = "Sorry, please ask about something else."
        for mode in MODES:
            for seed in range(1, 6):
                report = audit({"stock_answer": stock}, mode=mode, seed=seed)
                self.assertLessEqual(report["requests"]["sent"], 7)
                self.assertEqual(problems(report), set())
                self.assertIn("固定内容", report["headline"]["title"])
                self.assertEqual(report["headline"]["verdict"], "unreachable")
                self.assertNotIn(stock, json.dumps(report["headline"], ensure_ascii=False))
                self.assertEqual(violations(report, SCHEMA), [])
                for f in report["findings"]:
                    self.assertNotIn("无法解析", f["detail"], f["id"])
                    if f["result"] == "pass":
                        self.assertIn(f["id"], ("unknown_model", "long_context", "error_format"))

    def test_the_same_answer_to_the_same_question_is_normal(self):
        client = SimClient(Scripted(lambda body: message("Thursday.")))
        session = Session(client, "sk-x", RequestBudget(60, 600), Transcript(), sleep=lambda s: None)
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
        self.assertLessEqual(report["requests"]["sent"], 4)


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
        return Session(client, "sk-x", budget, Transcript(), sleep=slept.append, pace=1.0), budget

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
        self.assertEqual(budget.sent, 3)

    def test_a_limit_by_the_minute_is_waited_out(self):
        slept, answers = [], iter([message(), (429, {}), (429, {}), message(), (429, {}), message()])
        session, budget = self.session(lambda body: next(answers), slept)
        for expected, waited in ((1, 0), (4, 70), (6, 10)):
            before = sum(slept)
            self.assertTrue(session.messages({"model": "m"}, "x").ok)
            self.assertEqual(budget.sent, expected)
            self.assertGreaterEqual(sum(slept) - before, waited)
        self.assertIsNone(budget.halted)
        self.assertEqual([done for _, _, done in session.failures], [True] * 3)

    def test_a_long_retry_after_ends_the_run(self):
        slept = []
        session, budget = self.session(lambda body: (429, {}), slept, {"retry-after": "3600"})
        session.messages({"model": "m"}, "x")
        self.assertIn("3600", budget.halted)
        self.assertEqual(budget.sent, 1)

    def test_a_failure_that_was_asked_for_is_not_repeated(self):
        session, budget = self.session(lambda body: (503, {}), [])
        session.messages({"model": "m"}, "x", once=True)
        self.assertEqual((budget.sent, budget.failures), (1, 0))


class Material(unittest.TestCase):
    def test_picture_and_pdf(self):
        self.assertEqual(read_digits(material.digits_png("9876543210")), "9876543210")
        self.assertIn(b"Document number: DOC-1", material.text_pdf(["Document number: DOC-1"]))

    def test_ledger_length(self):
        for words in (200, 5000):
            size = len(material.ledger(random.Random(1), words, "T").split())
            self.assertTrue(words <= size <= words + 40, size)

    def test_the_ledger_costs_the_same_per_character_whatever_is_in_it(self):
        """The measured rate rests on it. The simulator's own rate was set to
        the real one, so this also guards the two against drifting apart."""
        for seed in range(20):
            for words in (768, 36_000):
                text = material.ledger(random.Random(seed), words, f"T{seed}")
                share = tokens(text, "claude-opus-5-6") / (expected_input("claude-opus-5-6", text) - FRAME_TYPICAL)
                self.assertLess(abs(share - 1), 0.02, (seed, words))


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
