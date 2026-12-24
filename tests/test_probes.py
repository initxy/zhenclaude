"""Single checks on replies that must not be misread. Several of these are
regressions: the first version of the tool got them wrong."""

import json
import re
import unittest
from types import SimpleNamespace

from relayaudit.models import PROFILES
from relayaudit.probes import billing, conversation, features, injection, protocol, signature
from relayaudit.prompts import BUILTIN
from relayaudit.sim import SimRelay, SimUpstream
from relayaudit.verdict import passed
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
    """The relay answers with real blocks; `twist` changes what it says about
    those sent back. The old runner passed whenever a signature was present."""

    def run_with(self, twist, model="claude-opus-5-6"):
        relay = SimRelay(SimUpstream())

        class Twisted(Scripted):
            def handle(self, path, headers, body, account=""):
                replayed = next((b for m in body["messages"] if isinstance(m["content"], list) for b in m["content"]
                                 if b.get("type") == "thinking"), None)
                got = twist(body, replayed) if replayed else None
                return got or relay.handle(path, headers, body)
        return by_id(signature.run(context(Twisted(None), model=model)))

    @staticmethod
    def noted(*reasons, **kw):
        status, reply = message(**kw)
        return status, {**reply, "input_transformations": [{"type": "thinking_dropped", "reason": r} for r in reasons]}

    def test_a_relay_that_accepts_everything(self):
        found = self.run_with(lambda body, block: self.noted())
        self.assertEqual({c: f.verdict.value for c, f in found.items()}, {
            "signature_tamper": "anomaly", "signature_binding": "unknown", "model_binding": "unknown", "thinking_roundtrip": "unknown"})

    def test_a_relay_that_refuses_its_own_blocks(self):
        found = self.run_with(lambda body, block: (400, {"type": "error", "error": {"message": "no"}}))
        self.assertEqual(found["thinking_roundtrip"].severity, "major")
        self.assertEqual({found[c].verdict.value for c in signature.CHECKS[:-1]}, {"unknown"})

    def test_a_conversation_that_cannot_go_on_at_all(self):
        def no_second_turn(body):
            return (400, {"type": "error", "error": {}}) if len(body["messages"]) > 1 else relay.handle("/v1/messages", {}, body)
        relay = SimRelay(SimUpstream())
        found = by_id(signature.run(context(Scripted(no_second_turn))))
        self.assertEqual({f.verdict.value for f in found.values()}, {"unknown"})

    def test_an_outage_decides_nothing(self):
        found = self.run_with(lambda body, block: (529, {"type": "error", "error": {}}))
        self.assertEqual({f.verdict.value for f in found.values()}, {"unknown"})

    def test_a_relay_that_does_not_take_the_beta_controls(self):
        def strict(body, block):
            return (400, {"type": "error", "error": {}}) if "block_binding" in body["thinking"] else None
        found = self.run_with(strict)
        self.assertEqual({c: f.verdict.value for c, f in found.items()}, {
            "signature_tamper": "pass", "signature_binding": "pass", "model_binding": "unknown", "thinking_roundtrip": "unknown"})

    def test_a_block_that_works_in_any_conversation(self):
        found = self.run_with(lambda body, block: self.noted() if "Thank you!" in body["messages"][0]["content"] else None)
        self.assertEqual((found["signature_binding"].verdict, found["signature_binding"].severity), ("anomaly", "major"))
        self.assertEqual(found["signature_tamper"].verdict, "pass")

    def test_the_reader_of_the_other_model(self):
        """What the older model says about the block, and what follows from it."""
        for answer, verdict in ((self.noted("model_binding_mismatch"), "pass"), (self.noted(), "anomaly"),
                                (self.noted("organization_binding_mismatch"), "unknown"), (message(), "unknown"),
                                ((404, {"error": {"message": "no such model"}}), "unknown"), ((503, {}), "unknown")):
            found = self.run_with(lambda body, block: answer if body["model"] == "claude-opus-5-5" else None)
            self.assertEqual(found["model_binding"].verdict, verdict, answer)
        self.assertNotEqual(found["model_binding"].severity, "critical")

    def test_one_signature_for_several_replies(self):
        block = {"type": "thinking", "thinking": "", "signature": "S" * 40}
        ctx = context(Scripted(lambda body: message(content=[block, {"type": "text", "text": "Yes."}])))
        replies = [ctx.target.messages(ctx.body(f"Question {n}", max_tokens=9), "ask") for n in range(3)]
        finding = signature.reused([passed("signature_binding", "ok")], replies)[0]
        self.assertEqual((finding.severity, len(finding.evidence)), ("critical", 3))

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
        """The bank is only part of it: read whole requests."""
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
        for frame in (7, 9, 12):
            for added, verdict in ((0, "pass"), (15, "anomaly"), (130, "anomaly")):
                found = self.run_with(self.relay(added, frame=frame))["hidden_content"]
                self.assertEqual(found.observed["fixed_part"], frame + added)
                self.assertEqual(found.verdict, verdict, (frame, added))

    def test_a_canned_reply_is_not_counted(self):
        found = self.run_with(self.relay(says="Hi there! How can I help you today?"))["hidden_content"]
        self.assertEqual(found.verdict, "unknown")
        self.assertIn("与问题无关", found.detail)

    def test_no_usage_decides_nothing(self):
        self.assertEqual(self.run_with(self.relay(scale=0))["hidden_content"].verdict, "unknown")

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

    def run_with(self, model="claude-opus-5-6", answer=None, **faults):
        ctx = context(Scripted(answer) if answer else SimRelay(SimUpstream(), **faults), model=model)
        return by_id(billing.run(ctx)), [body for _, _, body in ctx.target._client.calls]

    def test_a_system_prompt_that_stays_put_costs_no_extra_request(self):
        for model in PROFILES:
            found, bodies = self.run_with(model)
            self.assertEqual(len(bodies), 3, model)
            self.assertIn("缓存仍命中", found["system_prompt"].detail, model)

    def test_a_system_prompt_moved_into_the_first_message(self):
        """It is still followed, and its cache still works while nothing changes."""
        found, bodies = self.run_with(fold_system=True)
        self.assertEqual((found["system_prompt"].verdict, found["system_prompt"].severity), ("anomaly", "minor"))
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
        self.assertIn("无法判定", found["system_prompt"].detail)

    def test_no_usage_is_not_a_missing_cache(self):
        found, bodies = self.run_with(answer=lambda body: message(input_tokens=0, output_tokens=0))
        self.assertEqual(found["cache_read"].verdict, "unknown")
        self.assertEqual(len(bodies), 3)


class Timing(unittest.TestCase):
    def test_arrival_times(self):
        def timed(*times):
            events = [{"type": "content_block_delta", "delta": {"type": "text_delta", "text": "7" * (1 + i % 4)}} for i in range(20)]
            response = SimpleNamespace(chunks=[(t, b"") for t in times])
            return protocol._timing(SimpleNamespace(exchange="T01", ok=True, events=events, response=response))
        self.assertEqual(timed(900, 1500, 2600).verdict, "pass")
        self.assertEqual(timed(3000, 3010, 3020).verdict, "anomaly")
        self.assertEqual(timed(300, 310, 320).verdict, "unknown")


class Protocol(unittest.TestCase):
    def run_with(self, answer):
        return by_id(protocol.run(context(Scripted(answer))))

    def test_two_deltas_are_too_few_to_judge_streaming(self):
        self.assertEqual(self.run_with(lambda body: message("OK"))["stream_timing"].verdict, "unknown")

    def test_output_that_was_counted_wrong(self):
        numbers = " ".join(map(str, range(1, 121)))
        thinking = [{"type": "thinking", "thinking": "", "signature": "s"}, {"type": "text", "text": numbers}]
        for count, content, verdict in ((241, None, "pass"), (230, None, "pass"), (290, None, "anomaly"), (180, None, "anomaly"),
                                        (0, None, "anomaly"), (900, None, "anomaly"), (900, thinking, "pass"), (5000, thinking, "anomaly")):
            found = self.run_with(lambda body: message(numbers, content=content, output_tokens=count))["output_tokens"]
            self.assertEqual(found.verdict, verdict, (count, found.detail))

    def test_the_shape_of_errors(self):
        for error, verdict in (({"type": "error", "error": {"type": "invalid_request_error", "message": "no"}}, "pass"),
                               ({"type": "error", "error": {"type": "new_api_error", "message": "no"}}, "pass"),
                               ({"error": {"type": "invalid_request_error", "message": "no"}}, "anomaly"),
                               ({"error": "no"}, "anomaly"), ({"type": "error", "error": {"message": "no"}}, "anomaly")):
            ctx = context(Scripted(lambda body: (400, error)))
            self.assertEqual(protocol.errors([({}, ctx.target.messages({"model": "m"}, "x"))]).verdict, verdict, error)
        self.assertEqual(protocol.errors([]).verdict, "unknown")

    def test_dated_model_id_is_the_same_model(self):
        for name, verdict in (("claude-opus-5-6-20261201", "pass"), ("claude-opus-5-60", "anomaly")):
            ctx = context(Scripted(lambda body: message(model=name)))
            body = ctx.body("What is the capital of France?", max_tokens=64)
            sent = [(body, ctx.target.messages(body, "ask"))]
            self.assertEqual(protocol.model_name("claude-opus-5-6", sent).verdict, verdict, name)

    def test_ids_a_gateway_made_up(self):
        for message_id, kind in (("msg_011CiLiMkBxJJvaCK2K7NnzH", "官方格式"), ("msg_f64ddcd7c79b43c09299909a", "自定义格式"),
                                 ("msg_f64ddcd7c79b43c09299909af64ddcd7", "自定义格式"), ("msg_bdrk_01abc", "Bedrock"),
                                 ("0f8fad5b-d9cb-469f-a165-70867728950e", "UUID"), ("chatcmpl-9", "OpenAI 格式")):
            self.assertEqual(protocol._id_kind(message_id), kind, message_id)

    def test_gateway_without_a_channel_did_not_swap_the_model(self):
        for status, verdict in ((404, "pass"), (503, "pass"), (500, "unknown"), (429, "unknown")):
            def answer(body):
                return message() if body["model"] == "claude-opus-5-6" else (status, {"error": {"message": "no channel"}})
            self.assertEqual(self.run_with(answer)["unknown_model"].verdict, verdict, status)


class Totals(unittest.TestCase):
    def judge(self, *rows, surplus=0, model="claude-opus-5-6"):
        ctx = context(Scripted(lambda body: message(input_tokens=next(seen))), model=model)
        ctx.shared["surplus"], seen = surplus, iter([n for n, _, _ in rows])
        for _, length, margin in rows:
            billing.counted(ctx, ctx.target.messages({"model": model}, "x"), "x" * length, margin=margin)
        return billing.totals(ctx)

    def test_against_the_measured_rate(self):
        exact = round(0.3585 * 10_000) + 8
        for seen, surplus, verdict, severity in ((exact, 0, "pass", None), (round(exact * 1.05), 0, "pass", None),
                                                 (round(exact * 1.08), 0, "anomaly", "major"), (round(exact * .75), 0, "anomaly", "minor"),
                                                 (exact + 900, 900, "pass", None)):
            found = self.judge((seen, 10_000, .06), surplus=surplus)
            self.assertEqual((found.verdict, found.severity), (verdict, severity), found.detail)

    def test_the_text_that_is_off_is_the_one_shown(self):
        found = self.judge((3593, 10_000, .06), (5000, 10_000, .12), (71_708, 200_000, .06))
        self.assertEqual((found.verdict, found.observed["input_tokens"]), ("anomaly", 5000))

    def test_the_numbers_of_two_real_relays(self):
        for characters, seen in ((180_590, 64_785), (180_493, 64_669), (4_034, 1_470)):
            self.assertEqual(self.judge((seen, characters, .06)).verdict, "pass")

    def test_models_with_another_tokenizer_are_not_judged(self):
        self.assertEqual(self.judge((9, 10_000, .06), model="claude-haiku-4-5").verdict, "skipped")


class CacheCharges(unittest.TestCase):
    def judge(self, *usages, marked=True):
        ctx = context(Scripted(lambda body: message(**next(rows))))
        rows, body = iter(usages), {"model": "m", "x": {"cache_control": 1} if marked else 1}
        return by_id(billing.charges([(body, ctx.target.messages(body, "x")) for _ in usages]))

    def test_lifetime(self):
        hour = {"cache_creation": {"ephemeral_1h_input_tokens": 700, "ephemeral_5m_input_tokens": 0}}
        short = {"cache_creation": {"ephemeral_1h_input_tokens": 0, "ephemeral_5m_input_tokens": 700}}
        write = {"cache_creation_input_tokens": 700}
        for usage, verdict in (({**write, **hour}, "anomaly"), ({**write, **short}, "pass"), (write, "unknown"), ({}, "unknown")):
            self.assertEqual(self.judge(usage)["cache_ttl"].verdict, verdict, usage)

    def test_nobody_asked(self):
        write = {"cache_creation_input_tokens": 700}
        self.assertEqual(self.judge(write, write, marked=False)["cache_unrequested"].observed["write"], 1400)
        self.assertEqual(self.judge(write, write)["cache_unrequested"].verdict, "pass")
        self.assertEqual(self.judge(dict(input_tokens=0))["cache_unrequested"].verdict, "unknown")


class Features(unittest.TestCase):
    def verdicts(self, answer):
        return {f.check: f.verdict.value for f in features.run(context(Scripted(answer)))}

    def test_a_clear_refusal_is_a_missing_feature_and_an_outage_is_not(self):
        for status, verdict in ((400, "anomaly"), (403, "anomaly"), (404, "anomaly"), (401, "unknown"), (402, "unknown"),
                                (500, "unknown")):
            refuse = Scripted(lambda body: (status, {"type": "error", "error": {"message": "no"}}))
            self.assertEqual(next(features.run(context(refuse))).verdict, verdict, status)

    def test_an_attachment_that_never_reached_the_model(self):
        got = self.verdicts(lambda body: message("I cannot see any attachment."))
        self.assertEqual(got, {"image_base64": "anomaly", "pdf_base64": "anomaly", "web_search": "unknown"})

    def test_a_search_that_was_called_and_never_run(self):
        call = [{"type": "tool_use", "id": "t", "name": "web_search", "input": {}}]
        self.assertEqual(self.verdicts(lambda body: message(content=call))["web_search"], "anomaly")


class LongTalks(unittest.TestCase):
    def test_a_poor_memory_is_not_a_lost_history(self):
        """The model overlooked the number, yet every round was paid for."""
        relay = SimRelay(SimUpstream())

        def forgetful(body):
            status, reply = relay.handle("/v1/messages", {}, body)
            if len(body["messages"]) > 6:
                reply["content"] = [{"type": "text", "text": "Which order do you mean?"}]
            return status, reply
        found = by_id(conversation.run(context(Scripted(forgetful))))
        self.assertEqual(found["history"].verdict, "unknown")

    def test_labels_decide_before_the_count_does(self):
        """An older model counts fewer tokens for the same text; nothing is missing."""
        found = by_id(conversation.run(context(SimRelay(SimUpstream(), swap_model="claude-sonnet-4-6"))))
        self.assertEqual(found["long_context"].verdict, "pass")


if __name__ == "__main__":
    unittest.main()
