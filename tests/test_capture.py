import json
import unittest

from relayaudit.probes.capture import assemble


def sse(events):
    return "".join(f"data: {json.dumps(e)}\n\n" for e in events)


class TestAssemble(unittest.TestCase):
    def test_json_body_passes_through(self):
        self.assertEqual(assemble('{"a": 1}', "application/json"), {"a": 1})

    def test_stream_assembles_thinking_and_text_blocks(self):
        stream = sse([
            {"type": "message_start", "message": {"id": "msg_1", "usage": {}}},
            {"type": "content_block_start", "index": 0,
             "content_block": {"type": "thinking", "thinking": "", "signature": ""}},
            {"type": "content_block_delta", "index": 0,
             "delta": {"type": "thinking_delta", "thinking": "reasoning "}},
            {"type": "content_block_delta", "index": 0,
             "delta": {"type": "signature_delta", "signature": "sig-"}},
            {"type": "content_block_delta", "index": 0,
             "delta": {"type": "signature_delta", "signature": "abc"}},
            {"type": "content_block_stop", "index": 0},
            {"type": "content_block_start", "index": 1,
             "content_block": {"type": "text", "text": ""}},
            {"type": "content_block_delta", "index": 1,
             "delta": {"type": "text_delta", "text": "OK"}},
            {"type": "content_block_stop", "index": 1},
            {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
             "usage": {"output_tokens": 10}},
        ])
        message = assemble(stream, "text/event-stream")
        self.assertEqual(message["id"], "msg_1")
        self.assertEqual(message["stop_reason"], "end_turn")
        self.assertEqual(message["usage"]["output_tokens"], 10)
        self.assertEqual(message["content"], [
            {"type": "thinking", "thinking": "reasoning ", "signature": "sig-abc"},
            {"type": "text", "text": "OK"},
        ])

    def test_error_event_short_circuits(self):
        message = assemble(sse([{"type": "error", "error": {"type": "overloaded"}}]),
                           "text/event-stream")
        self.assertEqual(message, {"type": "error", "error": {"type": "overloaded"}})


if __name__ == "__main__":
    unittest.main()
