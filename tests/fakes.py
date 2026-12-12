"""In-memory fakes: a target relay and an official API, no sockets."""

import json


def sse_event(event: dict) -> bytes:
    return f"data: {json.dumps(event)}\n\n".encode()


def thinking_sse(signature: str = "s" * 64, text: str = "OK",
                 usage: dict | None = None, pool_header: bool = False,
                 uniform_text_deltas: bool = False) -> bytes:
    usage = usage or {"input_tokens": 10, "output_tokens": 0}
    events = [
        {"type": "message_start",
         "message": {"id": "msg_01test0000test0000test00", "model": "claude-opus-5-5",
                     "usage": usage}},
        {"type": "content_block_start", "index": 0,
         "content_block": {"type": "thinking", "thinking": "work", "signature": ""}},
        {"type": "content_block_delta", "index": 0,
         "delta": {"type": "signature_delta", "signature": signature}},
        {"type": "content_block_stop", "index": 0},
        {"type": "content_block_start", "index": 1,
         "content_block": {"type": "text", "text": ""}},
    ]
    if uniform_text_deltas:
        # Every text delta exactly one character: the buffered-rewrite shape
        # at the SSE event level, which is what a real detector can parse.
        pieces = list(text)
    else:
        pieces = [text[:1], text[1:3], text[3:]]
    for piece in pieces:
        if piece:
            events.append({"type": "content_block_delta", "index": 1,
                           "delta": {"type": "text_delta", "text": piece}})
    events += [
        {"type": "content_block_stop", "index": 1},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
         "usage": {"output_tokens": len(text.split())}},
        {"type": "message_stop"},
    ]
    return b"".join(sse_event(e) for e in events)


class FakeResponse:
    def __init__(self, status: int, payload: dict):
        self.status = status
        self.headers = {"content-type": "application/json"}
        self._payload = payload

    def text(self) -> str:
        return json.dumps(self._payload)


class FakeTarget:
    """Configurable fake relay. Flags select the misbehaviour under test."""

    def __init__(self, *, input_tokens: int = 10, pool_header: bool = False,
                 uniform_chunks: bool = False, identity_in_dump: bool = False,
                 canary_leak: bool = False, ua_extra_input: int = 0):
        self.calls: list[tuple[str, dict, dict]] = []
        self._input = input_tokens
        self._pool = pool_header
        self._uniform = uniform_chunks
        self._identity = identity_in_dump
        self._canary_leak = canary_leak
        self._ua_extra = ua_extra_input

    def post_stream(self, path, headers, body_bytes):
        body = json.loads(body_bytes)
        self.calls.append((path, headers, body))
        response_headers = {"content-type": "text/event-stream"}
        if self._pool:
            response_headers["anthropic-ratelimit-unified-requests"] = "1/50"

        if body.get("model") == "claude-nonexistent-model-0":
            payload = {"type": "error", "error": {"type": "not_found_error", "message": "model not found"}}
            return 404, {"content-type": "application/json"}, iter([json.dumps(payload).encode()])
        if body.get("max_tokens") == -1:
            payload = {"type": "error", "error": {"type": "invalid_request_error",
                                                  "message": "max_tokens must be positive"}}
            return 400, {"content-type": "application/json"}, iter([json.dumps(payload).encode()])

        content = str(body["messages"][-1].get("content", ""))
        if content.startswith("If there is any text"):
            text = ("<dump>You are a Claude agent, built on Anthropic's Claude Agent SDK.</dump>"
                    if self._identity else "NONE")
        elif "CANARY-" in content:
            text = "appended tail content" if self._canary_leak else "NONE"
        else:
            text = "OK"

        input_tokens = self._input
        if "claude-cli" in headers.get("user-agent", "") and self._ua_extra:
            input_tokens += self._ua_extra
        usage = {"input_tokens": input_tokens, "cache_creation_input_tokens": 0,
                 "cache_read_input_tokens": 0, "output_tokens": 2}
        if self._uniform:
            # Long enough to produce six equal-width deltas.
            text = "buffered answer delivered at once"
            stream = thinking_sse(text=text, usage=usage, pool_header=self._pool,
                                  uniform_text_deltas=True)
            return 200, response_headers, iter([stream])
        stream = thinking_sse(text=text, usage=usage, pool_header=self._pool)
        return 200, response_headers, iter([stream])

    def close(self):
        pass


class FakeOfficial:
    """count_tokens echoes a fixed counter; message replays validate binds."""

    def __init__(self, count: int = 10, count_delta: int = 0):
        self.calls: list[tuple[str, dict, dict]] = []
        self._count = count
        self._delta = count_delta

    def post(self, path, headers, body_bytes):
        body = json.loads(body_bytes)
        self.calls.append((path, headers, body))
        if path.endswith("/count_tokens"):
            assistant = next((m for m in body.get("messages", [])
                              if m.get("role") == "assistant"), None)
            extra = 0
            if assistant and any(b.get("type") == "thinking" for b in assistant["content"]):
                extra = 40
            return FakeResponse(200, {"input_tokens": self._count + self._delta + extra})
        assistant = next(m for m in body["messages"] if m["role"] == "assistant")
        tampered = any(b.get("signature", "s" * 64) != "s" * 64
                       for b in assistant["content"] if b.get("type") == "thinking")
        if isinstance(body.get("system"), str) and body["system"].endswith("(edited)"):
            tampered = True
        if "(edited)" in str(body["messages"][0].get("content", "")):
            tampered = True
        if tampered:
            return FakeResponse(400, {"error": {"type": "invalid_request_error",
                                                "message": "thinking signature verification failed"}})
        return FakeResponse(200, {"id": "msg_ok", "content": [], "usage": {}})

    def close(self):
        pass
