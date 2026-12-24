"""One side of the audit: the endpoint under test, or the official API.

A session sends a request, retries once on a transient failure, records the
exchange and hands back a Reply that never raises on malformed content.
"""

import json
import re
import time
from dataclasses import dataclass, field

from .budget import RequestBudget
from .http import BlockedAddress, HTTPClient, Response
from .sse import assemble, decode, parse_events
from .transcript import Transcript

ANTHROPIC_VERSION = "2023-06-01"
# What the official Python SDK sends, so the run sees what ordinary API
# clients of the relay see.
USER_AGENT = "Anthropic/Python 2.5.0"
TRANSIENT = (408, 429, 500, 502, 503, 504, 529)
LIMITED = (429, 529)
LOCKED = (401, 402, 403)
MAX_WAIT, MAX_PACE = 30.0, 8.0
COUNT_FIELDS = ("model", "messages", "system", "tools", "tool_choice", "thinking")
SAME_ANSWER = 3
CODE = re.compile(r"\b[A-Z]{2,}-\w+")


def _question(body: dict) -> str:
    """The last thing asked."""
    content = (body.get("messages") or [{}])[-1].get("content") or ""
    return content if isinstance(content, str) else " ".join(str(b.get("text") or "") for b in content)


@dataclass
class Reply:
    exchange: str
    status: int
    headers: dict[str, str]
    message: dict | None
    events: list[dict] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    raw: str = ""
    response: Response | None = None
    retry: bool = True

    @property
    def ok(self) -> bool:
        return self.status == 200 and self.message is not None \
            and self.message.get("type") != "error"

    @property
    def error(self) -> dict:
        error = (self.message or {}).get("error")
        return error if isinstance(error, dict) else {}

    def why(self) -> str:
        """Short reason for a refused request, for a finding's detail."""
        if self.status == 0:
            return "连接失败"
        text = str(self.error.get("message") or "").strip()
        head = f"HTTP {self.status}" if self.status != 200 else "返回的内容读不懂"
        return f"{head}：{text[:160]}" if text else head

    @property
    def usage(self) -> dict:
        usage = (self.message or {}).get("usage")
        return usage if isinstance(usage, dict) else {}

    def tokens(self, name: str) -> int:
        value = self.usage.get(name)
        return value if isinstance(value, int) and not isinstance(value, bool) else 0

    @property
    def total_input(self) -> int:
        return self.tokens("input_tokens") + self.tokens("cache_creation_input_tokens") \
            + self.tokens("cache_read_input_tokens")

    @property
    def blocks(self) -> list[dict]:
        content = (self.message or {}).get("content")
        return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []

    def of_type(self, kind: str) -> list[dict]:
        return [b for b in self.blocks if b.get("type") == kind]

    @property
    def text(self) -> str:
        return "\n".join(str(b.get("text") or "") for b in self.of_type("text")).strip()

    @property
    def signed_thinking(self) -> list[dict]:
        return [b for b in self.of_type("thinking")
                if isinstance(b.get("signature"), str) and b["signature"]]

    @property
    def stop_reason(self) -> str | None:
        value = (self.message or {}).get("stop_reason")
        return value if isinstance(value, str) else None

    def no_answer(self) -> str | None:
        """Why this reply cannot be judged by its text, or None if it can."""
        if not self.ok:
            return f"请求没有成功（{self.why()}）"
        if self.stop_reason == "refusal":
            details = (self.message or {}).get("stop_details")
            category = details.get("category") if isinstance(details, dict) else None
            return "模型拒绝回答这道题" + (f"（类别 {str(category)[:40]}）" if category else "")
        if not self.text:
            return "长度上限都被思考用掉了，没有写出回答" if self.stop_reason == "max_tokens" \
                else "没有写出回答"
        return None

    @property
    def transformations(self) -> list[dict] | None:
        """The binding diagnostics, or None when the endpoint sent none."""
        value = (self.message or {}).get("input_transformations")
        return [t for t in value if isinstance(t, dict)] if isinstance(value, list) else None


class Session:
    """Sends one request at a time and leaves a gap after every reply. When the
    endpoint is busy the gap grows, and the budget ends the run if it stays so."""

    def __init__(self, side: str, client: HTTPClient, key: str, budget: RequestBudget,
                 transcript: Transcript, *, auth: str = "x-api-key", sleep=time.sleep,
                 on_request=None, pace: float = 0.0):
        self.side = side
        self._client = client
        self._key = key
        self._auth = auth
        self._budget = budget
        self._transcript = transcript
        self._sleep = sleep
        self._on_request = on_request
        self._pace = pace
        self._worked = False
        self._answers: dict[str, dict[str, list[str]]] = {}
        self._codes: set[str] = set()
        # Exchanges that got one stock sentence whatever was asked.
        self.canned: set[str] = set()

    def _pause(self, seconds: float) -> None:
        """Sleep in short steps, so cancelling does not have to wait."""
        while seconds > 0:
            self._budget.check()
            self._sleep(min(1.0, seconds))
            seconds -= 1.0

    def _headers(self, beta: str | None) -> dict[str, str]:
        headers = {
            "content-type": "application/json",
            "accept-encoding": "identity",
            "anthropic-version": ANTHROPIC_VERSION,
            "user-agent": USER_AGENT,
        }
        if self._auth == "bearer":
            headers["authorization"] = f"Bearer {self._key}"
        else:
            headers["x-api-key"] = self._key
        if beta:
            headers["anthropic-beta"] = beta
        return headers

    def _send(self, path: str, body: dict, purpose: str, beta: str | None = None) -> Reply:
        budget = self._budget
        if (budget.target_calls if self.side == "target" else budget.official_calls):
            self._pause(self._pace)
        if self.side == "target":
            budget.target_request()
        else:
            budget.official_request()
        if self._on_request:
            self._on_request(self.side, purpose)
        headers = self._headers(beta)
        log = dict(side=self.side, purpose=purpose, path=self._client.path(path),
                   headers=headers, body=body)
        try:
            response = self._client.post(path, headers, json.dumps(body, ensure_ascii=False).encode(),
                                         max_seconds=budget.remaining_s())
        except OSError as exc:
            exchange = self._transcript.add(**log, error=f"{type(exc).__name__}: {exc}"[:300])
            return Reply(exchange, 0, {}, None, problems=[str(exc)[:300]],
                         retry=not isinstance(exc, BlockedAddress))
        text = decode(response.body, response.headers.get("content-encoding")).decode("utf-8", "replace")
        exchange = self._transcript.add(**log, response=response, text=text)
        events, problems = [], []
        if "event-stream" in response.headers.get("content-type", "") or text.startswith(("event:", "data:")):
            events, problems = parse_events(text)
            message, more = assemble(events)
            problems += more
        else:
            try:
                message = json.loads(text)
            except ValueError:
                message = None
            if not isinstance(message, dict):
                message = None
        return Reply(exchange, response.status, response.headers, message, events, problems,
                     text, response)

    def _call(self, path: str, body: dict, purpose: str, beta=None, once=False) -> Reply:
        reply = self._send(path, body, purpose, beta)
        self._watch(reply, body)
        if not self._busy(reply) or (once and reply.status not in LIMITED):
            return reply
        wait = self._back_off(reply)
        if once or self._budget.halted or wait >= self._budget.remaining_s():
            return reply
        self._pause(wait)
        again = self._send(path, body, purpose + "（重试）", beta)
        self._watch(again, body)
        if self._busy(again):
            self._back_off(again)
        return again

    @staticmethod
    def _busy(reply: Reply) -> bool:
        return reply.retry and (reply.status == 0 or reply.status in TRANSIENT)

    def _back_off(self, reply: Reply) -> float:
        """Seconds to wait before trying again. Slows everything that follows."""
        try:
            wait = max(1.0, float(reply.headers.get("retry-after", "")))
        except ValueError:
            wait = 10.0 if reply.status in LIMITED else 3.0
        if self.side == "target":
            self._budget.note_failure()
            if reply.status in LIMITED:
                self._pace = min(MAX_PACE, max(1.0, self._pace) * 2)
            if wait > MAX_WAIT:
                self._budget.halt(f"中转要求等 {wait:.0f} 秒再发，就停下了")
        return min(wait, MAX_WAIT)

    def _watch(self, reply: Reply, body: dict) -> None:
        """Notice a refusal, and a relay that locks the key half way: what
        fails after that says nothing about the feature being tried."""
        if reply.ok:
            self._worked = True
            if self.side == "target":
                self._budget.note_success()
                self._note_answer(reply, body)
            if reply.stop_reason == "refusal":
                self._budget.note_refusal()
        elif self.side == "target" and reply.status in LOCKED and self._worked:
            simple = {"model": body.get("model"), "max_tokens": 16,
                      "messages": [{"role": "user", "content": "Which day comes after Monday?"}]}
            again = self._send("/v1/messages", simple, "确认 Key 还能不能用")
            if again.status in LOCKED:
                self._budget.halt(f"中转在检测中途停用了这把 Key（{again.why()}）")

    def _note_answer(self, reply: Reply, body: dict) -> None:
        """Some relays spot a test and answer every question with one sentence,
        without asking a model. More questions would only bother them."""
        said, asked = " ".join(reply.text.split()), _question(body)
        self._codes.update(CODE.findall(json.dumps(body)))
        # A sentence with one of our codes in it was written for a request,
        # even if it is an old one sent again; fresh_reply judges that.
        if not said or not asked or self._codes & set(CODE.findall(said)):
            return
        questions = self._answers.setdefault(said, {})
        # Questions that differ in their numbers only may well get one answer.
        questions.setdefault(re.sub(r"\d+", "#", CODE.sub("#", asked)), []).append(reply.exchange)
        if len(questions) >= SAME_ANSWER:
            self.canned = {exchange for ids in questions.values() for exchange in ids}
            self._budget.halt(f"问了 {len(questions)} 个不同的问题，回的都是同一句话，就停下了")

    def messages(self, body: dict, purpose: str, *, beta=None, once=False) -> Reply:
        """once: a failure is an expected answer here, so do not try again."""
        return self._call("/v1/messages", body, purpose, beta, once)

    def count_tokens(self, body: dict, purpose: str) -> tuple[int | None, str]:
        """(input tokens, exchange id). Only fields the endpoint takes are
        sent; max_tokens and stream belong to /v1/messages."""
        payload = {k: body[k] for k in COUNT_FIELDS if k in body}
        reply = self._call("/v1/messages/count_tokens", payload, purpose)
        value = (reply.message or {}).get("input_tokens")
        ok = reply.status == 200 and isinstance(value, int) and not isinstance(value, bool)
        return (value if ok else None), reply.exchange
