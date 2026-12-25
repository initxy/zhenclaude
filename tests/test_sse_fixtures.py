"""Small, deterministic offline protocol fixtures.

These are synthetic events shaped like documented API responses, not recorded
vendor payloads. They protect stream assembly against malformed lifecycle
events without spending requests or relying on the simulator alone.
"""

import json
import unittest

from relayaudit.sse import assemble, parse_events


def text_block(index=0):
    return {"type": "content_block_start", "index": index,
            "content_block": {"type": "text", "text": ""}}


def delta(index=0, text="hello"):
    return {"type": "content_block_delta", "index": index,
            "delta": {"type": "text_delta", "text": text}}


def stop(index=0):
    return {"type": "content_block_stop", "index": index}


def stream(events):
    start = {"type": "message_start", "message": {"id": "msg_fixture", "model": "claude-opus-5-6",
                                                  "usage": {"input_tokens": 10, "output_tokens": 1}}}
    end = {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
           "usage": {"output_tokens": 2}}
    return [start, *events, end, {"type": "message_stop"}]


class SSELifecycle(unittest.TestCase):
    def assert_problem(self, events, fragment):
        _, problems = assemble(events)
        self.assertTrue(any(fragment in p for p in problems), (fragment, problems))

    def test_valid_two_blocks_and_unknown_event(self):
        events = stream([text_block(), delta(), stop(), text_block(1),
                         {"type": "future_event"}, delta(1, " world"), stop(1), {"type": "ping"}])
        message, problems = assemble(events)
        self.assertEqual(problems, [])
        self.assertEqual([b["text"] for b in message["content"]], ["hello", " world"])

    def test_delta_after_stop(self):
        self.assert_problem(stream([text_block(), stop(), delta()]), "停止后仍收到 delta")

    def test_duplicate_stop(self):
        self.assert_problem(stream([text_block(), stop(), stop()]), "重复 stop")

    def test_delta_without_start(self):
        self.assert_problem(stream([delta()]), "没有对应的内容块")

    def test_stop_without_start(self):
        self.assert_problem(stream([stop()]), "没有对应的内容块")

    def test_stop_before_all_blocks_close(self):
        self.assert_problem(stream([text_block(), text_block(1), stop()]), "未收到 content_block_stop")

    def test_usage_output_tokens_cannot_go_backwards(self):
        events = stream([text_block(), delta(), stop()])
        events.insert(-2, {"type": "message_delta", "delta": {}, "usage": {"output_tokens": 1}})
        events[-2]["usage"]["output_tokens"] = 0
        self.assert_problem(events, "usage.output_tokens 倒退")

    def test_message_stop_is_terminal_except_ping(self):
        events = stream([text_block(), delta(), stop()])
        events += [{"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "late"}}]
        self.assert_problem(events, "message_stop 后")

    def test_malformed_data_is_a_problem_not_an_exception(self):
        events, problems = parse_events('data: {bad json}\n\ndata: [1,2]\n\n: comment\n')
        self.assertEqual(events, [])
        self.assertEqual(len(problems), 2)

    def test_error_event_returns_error_object(self):
        message, _ = assemble([{"type": "error", "error": {"type": "overloaded_error", "message": "busy"}}])
        self.assertEqual(message["type"], "error")


if __name__ == "__main__":
    unittest.main()
