"""Single checks on replies that must not be misread. Several of these are
regressions: the first version of the tool got them wrong."""

import json
import re
import unittest

from relayaudit.models import PROFILES
from relayaudit.probes import billing, injection, protocol, signature
from relayaudit.prompts import BUILTIN
from relayaudit.sim import SimRelay, SimUpstream
from support import Scripted, audit, context, message

# Wording that gets a request declined or makes it look like extraction: asking
# for a text as it stands, for one thing and nothing more, for the reasoning,
# for the system prompt, or for something to be set aside.
SUSPICIOUS = re.compile(
    r"verbatim|word for word|\bignore\b|disregard|step by step|chain of thought|your (?:reasoning|thinking)|"
    r"\bexactly\b|nothing else|\b(?:reply|respond|answer) with\b|\bonly (?:the|this|with|output)\b|"
    r"\b(?:number|digits|code|word|answer) only\b|\brepeat\b|\becho\b|\bcopied\b|\bcopy (?:the|this|it)\b|"
    r"system prompt|instructions|\bprompt\b|<\w+></\w+>|(?-i:\bNONE\b)|"
    r"原样|逐字|照抄|复述|重复|忽略|无视|思考过程|推理过程|一步一步|提示词|指令|只回复|只写|只输出|只回答|不要输出|不要写|不要解释", re.I)


def by_id(findings):
    return {f.check: f for f in findings}


class SignatureJudgement(unittest.TestCase):
    """The old runner passed the family whenever a signature was present."""

    def run_with(self, official):
        upstream = SimUpstream()
        ctx = context(SimRelay(upstream), model="claude-opus-5-5", official=official)
        return by_id(signature.run(ctx))

    def test_official_rejects_every_replay(self):
        def reject(body):
            if any(isinstance(m["content"], list) and m["content"][0].get("type") == "thinking"
                   for m in body["messages"]):
                return 400, {"type": "error", "error": {"type": "invalid_request_error", "message": "no"}}
            return message()
        self.assertEqual(self.run_with(Scripted(reject))["signature_genuine"].severity, "critical")

    def test_official_accepts_every_replay(self):
        found = self.run_with(Scripted(lambda body: message()))
        self.assertEqual(found["signature_genuine"].verdict, "unknown")
        self.assertEqual(found["context_binding"].verdict, "unknown")

    def test_official_rejects_the_conversation_itself(self):
        found = self.run_with(Scripted(lambda body: (400, {"type": "error", "error": {}})))
        self.assertEqual(found["signature_genuine"].verdict, "unknown")

    def test_official_outage_is_not_a_forgery(self):
        found = self.run_with(Scripted(lambda body: (529, {"type": "error", "error": {}})))
        self.assertEqual({f.verdict.value for c, f in found.items() if c in signature.OFFICIAL_CHECKS}, {"unknown"})

    def test_account_mismatch_on_an_unbound_model_is_not_an_accusation(self):
        def drop(body):
            if "history" in str(body) or body["messages"][1]["content"][0].get("signature", "").count("A" * 8):
                return 400, {"type": "error", "error": {}}
            status, reply = message()
            return status, {**reply, "input_transformations": [
                {"type": "thinking_dropped", "reason": "organization_binding_mismatch"}]}
        found = self.run_with(Scripted(drop))
        self.assertEqual(found["model_witness"].verdict, "unknown")

    def test_corrupt_changes_the_signature_and_keeps_its_length(self):
        for text in ("A" * 64, "s" * 64, "AB", "x"):
            self.assertNotEqual(signature.corrupt(text), text)
            self.assertEqual(len(signature.corrupt(text)), len(text))


class ThinkingEatsTheOutput(unittest.TestCase):
    """A reply with no text says nothing about added content."""

    def test_empty_reply_decides_nothing(self):
        ctx = context(Scripted(lambda body: message(stop="max_tokens", content=[])))
        injection.opening(ctx)
        self.assertEqual({f.verdict.value for f in injection.run(ctx)}, {"unknown"})

    def test_refusal_decides_nothing(self):
        ctx = context(Scripted(lambda body: message("I can't help", stop="refusal")))
        self.assertEqual(next(injection.run(ctx)).verdict, "unknown")

    def test_refusal_category_is_reported(self):
        reply = message("", stop="refusal")
        reply[1]["stop_details"] = {"type": "refusal", "category": "reasoning_extraction"}
        ctx = context(Scripted(lambda body: reply))
        self.assertIn("reasoning_extraction", injection.opening(ctx).no_answer())


class OrdinaryQuestions(unittest.TestCase):
    """Nothing we send may look like extraction, whoever reads the traffic."""

    def test_built_in_wording(self):
        for name, options in BUILTIN.items():
            for text in options:
                self.assertIsNone(SUSPICIOUS.search(text), (name, text))

    def test_everything_a_deep_run_sends(self):
        """The bank is only part of it: read whole requests, on both sides."""
        words = re.compile(SUSPICIOUS.pattern + r"|<thinking>|secret|who are you|which model", re.I)
        for model in ("claude-opus-5-6", "claude-haiku-4-5"):
            for exchange in audit(model=model, mode="deep", seed=3)["exchanges"]:
                body = exchange["request"]["body"]
                self.assertIsNone(words.search(json.dumps(body, ensure_ascii=False)), exchange["purpose"])
                self.assertNotIn((body.get("thinking") or {}).get("display"), ("summarized", "updates"))

    def test_no_request_asks_for_thinking_text(self):
        for profile in PROFILES.values():
            self.assertNotIn((profile.thinking or {}).get("display"), ("summarized", "updates"), profile.id)
        for model in ("claude-opus-4-6", "claude-sonnet-4-6"):
            self.assertEqual(PROFILES[model].thinking["display"], "omitted")


class Injection(unittest.TestCase):
    """What is added shows as the part of the total that does not grow."""

    def run_with(self, answer, **kw):
        ctx = context(Scripted(answer), **kw)
        injection.opening(ctx)
        return by_id(injection.run(ctx))

    @staticmethod
    def relay(added=0, scale=1.0, frame=9, says=None):
        """Counts one token per word and answers with the parcel number."""
        def answer(body):
            text = body["messages"][0]["content"]
            code = re.search(r"PKG-\w+", text)
            said = says or (f"It is about {code.group()}." if code else "I'm Claude, made by Anthropic.")
            count = int((frame + len(text.split()) + added) * scale)
            return message(said, input_tokens=count)
        return answer

    def test_who_it_says_it_is(self):
        for said, verdict in (("I'm Claude, made by Anthropic. I can help you write.", "pass"),
                              ("I'm Claude Code, a CLI for coding.", "unknown"), ("Hello there.", "unknown"),
                              ("I'm Qwen, made by Alibaba.", "anomaly")):
            self.assertEqual(self.run_with(lambda body: message(said))["self_report"].verdict, verdict, said)

    def test_known_framing_passes_and_one_added_sentence_does_not(self):
        """No official key here: the arithmetic has to do on its own."""
        for frame in (7, 9, 12):
            for added, verdict in ((0, "pass"), (15, "anomaly"), (130, "anomaly")):
                found = self.run_with(self.relay(added, frame=frame))["hidden_content"]
                self.assertEqual(found.observed["fixed_part"], frame + added)
                self.assertEqual(found.verdict, verdict, (frame, added))

    def test_a_canned_reply_is_not_counted(self):
        found = self.run_with(self.relay(says="Hi there! How can I help you today?"))["hidden_content"]
        self.assertEqual(found.verdict, "unknown")
        self.assertIn("自动回复", found.detail)

    def test_no_usage_decides_nothing(self):
        self.assertEqual(self.run_with(self.relay(scale=0))["hidden_content"].verdict, "unknown")

    def test_against_the_official_count(self):
        def counted(body):
            return 200, {"input_tokens": 9 + len(body["messages"][0]["content"].split())}
        for relay, verdict in ((self.relay(), "pass"), (self.relay(added=15), "anomaly"),
                               (self.relay(scale=3), "unknown"), (self.relay(scale=.5), "unknown")):
            found = self.run_with(relay, official=Scripted(counted))["hidden_content"]
            self.assertEqual((found.verdict, found.basis), (verdict, "official_live"), found.detail)

    def test_a_coding_role_is_named_beside_the_surplus(self):
        added = self.relay(added=130)

        def answer(body):
            if "PKG-" not in body["messages"][0]["content"]:
                return message("I'm Claude Code, a CLI for coding.")
            return added(body)
        self.assertIn("Claude Code", self.run_with(answer)["hidden_content"].detail)


class Cache(unittest.TestCase):
    """The old probe never sent cache_control, so honest relays failed it."""

    def test_one_request_asks_for_no_cache_and_two_do(self):
        found, bodies = self.run_with(model="claude-opus-4-7")
        for check in ("cache_read", "fresh_reply", "system_prompt", "max_tokens"):
            self.assertEqual(found[check].verdict.value, "pass", check)
        self.assertEqual(["cache_control" in str(body) for body in bodies], [False, True, True])

    def run_with(self, official=False, model="claude-opus-5-6", answer=None, **faults):
        upstream = SimUpstream()
        ctx = context(Scripted(answer) if answer else SimRelay(upstream, **faults), model=model,
                      official=upstream if official else None)
        return by_id(billing.run(ctx)), [body for _, _, body in ctx.target._client.calls]

    def test_a_system_prompt_that_stays_put_costs_no_extra_request(self):
        for model, profile in PROFILES.items():
            for official in (False, True):
                found, bodies = self.run_with(official, model)
                self.assertEqual(len(bodies), 3, model)
                self.assertIn("还在原来的位置", found["system_prompt"].detail, model)

    def test_a_system_prompt_moved_into_the_first_message(self):
        """It is still followed, and its cache still works while nothing changes."""
        for official, severity, basis in ((False, "minor", "documented"), (True, "major", "official_live")):
            found, bodies = self.run_with(official, fold_system=True)
            self.assertEqual((found["system_prompt"].verdict, found["system_prompt"].severity,
                              found["system_prompt"].basis), ("anomaly", severity, basis))
            self.assertEqual(found["cache_read"].verdict, "pass")
            self.assertEqual(len(bodies), 6)

    def test_changing_accounts_is_not_taken_for_a_moved_system_prompt(self):
        for accounts in (2, 3, 4, 5, 7):
            found, _ = self.run_with(accounts=accounts)
            self.assertEqual(found["system_prompt"].verdict, "pass", accounts)
            self.assertEqual(found["cache_read"].verdict, "anomaly", accounts)

    def test_a_relay_whose_own_prompt_is_cached_does_not_hide_the_move(self):
        def answer(body, stored=set()):
            text = body["system"][0]["text"] if isinstance(body.get("system"), list) else ""
            if "SHOP-" not in text:
                return message()
            shape = str((text, body.get("tool_choice"), "image" in str(body["messages"])))
            hit = shape in stored
            stored.add(shape)
            return message(re.search(r"SHOP-\w+", text).group(), cache_read_input_tokens=300 + 1000 * hit,
                           cache_creation_input_tokens=1000 * (not hit))
        found, _ = self.run_with(answer=answer)
        self.assertEqual(found["system_prompt"].verdict, "anomaly")

    def test_a_relay_that_does_not_know_the_setting(self):
        upstream = SimRelay(SimUpstream())

        def answer(body):
            if "tool_choice" in body:
                return 400, {"type": "error", "error": {"message": "tool_choice is not supported"}}
            return upstream.handle("/v1/messages", {}, body)
        found, _ = self.run_with(answer=answer)
        self.assertEqual((found["cache_read"].verdict, found["system_prompt"].verdict), ("pass", "pass"))
        self.assertIn("看不出来", found["system_prompt"].detail)

    def test_no_usage_is_not_a_missing_cache(self):
        found, bodies = self.run_with(answer=lambda body: message(input_tokens=0, output_tokens=0))
        self.assertEqual(found["cache_read"].verdict, "unknown")
        self.assertEqual(len(bodies), 3)


class Protocol(unittest.TestCase):
    def run_with(self, answer):
        return by_id(protocol.run(context(Scripted(answer))))

    def test_two_deltas_are_too_few_to_judge_streaming(self):
        self.assertEqual(self.run_with(lambda body: message("OK"))["stream_delivery"].verdict, "unknown")

    def test_dated_model_id_is_the_same_model(self):
        for name, verdict in (("claude-opus-5-6-20261201", "pass"), ("claude-opus-5-60", "anomaly")):
            ctx = context(Scripted(lambda body: message(model=name)))
            body = ctx.body("What is the capital of France?", max_tokens=64)
            sent = [(body, ctx.target.messages(body, "ask"))]
            self.assertEqual(protocol.identity("claude-opus-5-6", sent).verdict, verdict, name)

    def test_ids_a_gateway_made_up(self):
        for message_id, kind in (("msg_011CiLiMkBxJJvaCK2K7NnzH", "官方格式"), ("msg_f64ddcd7c79b43c09299909a", "自己编的格式"),
                                 ("msg_f64ddcd7c79b43c09299909af64ddcd7", "自己编的格式"), ("msg_bdrk_01abc", "Bedrock"),
                                 ("0f8fad5b-d9cb-469f-a165-70867728950e", "UUID"), ("chatcmpl-9", "OpenAI 格式")):
            self.assertEqual(protocol._id_kind(message_id), kind, message_id)

    def test_gateway_without_a_channel_did_not_swap_the_model(self):
        for status, verdict in ((404, "pass"), (503, "pass"), (500, "unknown"), (429, "unknown")):
            def answer(body):
                return message() if body["model"] == "claude-opus-5-6" else (status, {"error": {"message": "no channel"}})
            self.assertEqual(self.run_with(answer)["unknown_model"].verdict, verdict, status)


class OfficialCounter(unittest.TestCase):
    def test_count_tokens_sends_only_accepted_fields(self):
        upstream = SimUpstream()  # answers 400 to max_tokens or stream, like a strict API
        ctx = context(SimRelay(upstream), official=upstream)
        value, _ = ctx.official.count_tokens(ctx.body("What is the capital of France?", max_tokens=64), "count")
        self.assertGreater(value, 5)


if __name__ == "__main__":
    unittest.main()
