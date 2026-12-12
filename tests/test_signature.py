import json
import unittest

from relayaudit.budget import RequestBudget
from relayaudit.probes.signature import (
    SignatureUnavailable, build_replay_body, mutate, run_signature_probe,
)


SIG = "s" * 64


def sse_text(events):
    return "".join(f"data: {json.dumps(e)}\n\n" for e in events)


def thinking_stream(signature="s" * 64):
    events = [
        {"type": "message_start", "message": {"id": "msg_1", "usage": {}}},
        {"type": "content_block_start", "index": 0,
         "content_block": {"type": "thinking", "thinking": "work", "signature": ""}},
        {"type": "content_block_delta", "index": 0,
         "delta": {"type": "signature_delta", "signature": signature}},
        {"type": "content_block_stop", "index": 0},
        {"type": "content_block_start", "index": 1,
         "content_block": {"type": "text", "text": "729"}},
        {"type": "content_block_stop", "index": 1},
    ]
    return sse_text(events)


class FakeResponse:
    def __init__(self, status, payload):
        self.status = status
        self.headers = {"content-type": "application/json"}
        self._payload = payload

    def text(self):
        return json.dumps(self._payload)


class FakeTarget:
    def __init__(self, status=200):
        self.status = status
        self.calls = []

    def post_stream(self, path, headers, body):
        self.calls.append((path, headers, body))
        if self.status != 200:
            return self.status, {"content-type": "application/json"}, iter([b'{"error":{}}'])
        return 200, {"content-type": "text/event-stream"}, iter([thinking_stream().encode()])


class FakeOfficial:
    def __init__(self):
        self.calls = []

    def post(self, path, headers, body_bytes):
        body = json.loads(body_bytes)
        self.calls.append((path, headers, body))
        if path.endswith("/count_tokens"):
            assistant = next(m for m in body["messages"] if m["role"] == "assistant")
            has_thinking = any(b.get("type") == "thinking" for b in assistant["content"])
            return FakeResponse(200, {"input_tokens": 120 if has_thinking else 80})

        tampered = False
        assistant = next(m for m in body["messages"] if m["role"] == "assistant")
        if any(b.get("signature") != SIG for b in assistant["content"]
               if b.get("type") == "thinking"):
            tampered = True
        if isinstance(body["system"], str) and body["system"].endswith("(edited)"):
            tampered = True
        if "(edited)" in body["messages"][0]["content"]:
            tampered = True
        if tampered:
            return FakeResponse(400, {"error": {"type": "invalid_request",
                                                "message": "thinking signature verification failed"}})
        return FakeResponse(200, {"id": "msg_ok", "content": [], "usage": {}})


class TestMutations(unittest.TestCase):
    def _capture(self):
        return {
            "req_body": {"model": "m", "system": "sys",
                         "messages": [{"role": "user", "content": "hi"}]},
            "reply": {"content": [
                {"type": "thinking", "thinking": "work", "signature": SIG},
                {"type": "text", "text": "729"},
            ]},
        }

    def test_none_leaves_body_intact(self):
        body = build_replay_body(self._capture(), "m", "none")
        self.assertNotIn("_unknown", json.dumps(body))
        self.assertEqual(body["thinking"]["block_binding"]["prefix_mismatch_behavior"], "error")

    def test_signature_tamper_changes_eight_chars(self):
        body = build_replay_body(self._capture(), "m", "signature")
        signature = next(b["signature"] for m in body["messages"]
                         if m["role"] == "assistant" for b in m["content"]
                         if b.get("type") == "thinking")
        self.assertNotEqual(signature, SIG)
        self.assertEqual(len(signature), len(SIG))

    def test_system_and_message_mutations(self):
        system_body = build_replay_body(self._capture(), "m", "system")
        self.assertTrue(system_body["system"].endswith("(edited)"))
        message_body = build_replay_body(self._capture(), "m", "message")
        self.assertIn("(edited)", message_body["messages"][0]["content"])

    def test_tamper_without_signed_block_raises(self):
        body = {"messages": [{"role": "assistant",
                              "content": [{"type": "text", "text": "x"}]}]}
        with self.assertRaises(SignatureUnavailable):
            mutate(body, "signature")


class TestRunSignatureProbe(unittest.TestCase):
    def test_full_probe_collects_replays_and_delta(self):
        target, official = FakeTarget(), FakeOfficial()
        budget = RequestBudget(max_target=15, deadline_s=60)
        evidence = run_signature_probe(target, "sk-target", official, "sk-official",
                                       budget, "claude-opus-5-5")
        self.assertTrue(evidence["available"])
        self.assertEqual(evidence["signature_lengths"], [len(SIG)])
        self.assertEqual([r["mutation"] for r in evidence["replays"]],
                         ["none", "signature", "system", "message"])
        statuses = {r["mutation"]: r["status"] for r in evidence["replays"]}
        self.assertEqual(statuses["none"], 200)
        self.assertEqual(statuses["signature"], 400)
        self.assertEqual(statuses["system"], 400)
        self.assertEqual(statuses["message"], 400)
        self.assertEqual(evidence["read_delta"]["delta"], 40)
        self.assertEqual(budget.target_calls, 1)
        self.assertEqual(budget.official_calls, 6)

    def test_produce_failure_marks_unavailable(self):
        target, official = FakeTarget(status=500), FakeOfficial()
        evidence = run_signature_probe(target, "sk-target", official, "sk-official",
                                       RequestBudget(15, 60), "m")
        self.assertFalse(evidence["available"])
        self.assertIn("500", evidence["unavailable_reason"])
        self.assertEqual(official.calls, [])


if __name__ == "__main__":
    unittest.main()
