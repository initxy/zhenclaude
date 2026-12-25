"""The connection to the endpoint under test.

A session sends a request, retries once on a transient failure, records the
exchange and hands back a Reply that never raises on malformed content.
"""

import json
import re
import time
from dataclasses import dataclass, field

from .budget import RequestBudget
from .failures import KINDS, Failure, from_exception, from_response
from .http import HTTPClient, Response
from .sse import assemble, decode, parse_events
from .transcript import Transcript

ANTHROPIC_VERSION = "2023-06-01"
# What the official Python SDK sends, so the run sees what ordinary API
# clients of the relay see.
USER_AGENT = "Anthropic/Python 2.5.0"
TRANSIENT = (408, 429, 500, 502, 503, 504, 529)
LIMITED = (429, 529)
LOCKED = (401, 402, 403)
MAX_WAIT, MAX_PACE = 60.0, 12.0
SAME_ANSWER = 3
CODE = re.compile(r"\b[A-Z]{2,}-\w+")


def _question(body: dict) -> str:
    """The last thing asked."""
    content = (body.get("messages") or [{}])[-1].get("content") or ""
    return content if isinstance(content, str) else " ".join(str(b.get("text") or "") for b in content)


@dataclass
class Reply:
    exchange: str
    status: int  # what it amounts to; see Failure.status
    headers: dict[str, str]
    message: dict | None
    events: list[dict] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    raw: str = ""
    response: Response | None = None
    failure: Failure | None = None

    @property
    def ok(self) -> bool:
        return self.failure is None

    def why(self) -> str:
        """Short reason for a refused request, for a finding's detail."""
        return self.failure.why() if self.failure else ""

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
            return f"请求未成功（{self.why()}）"
        if self.stop_reason == "refusal":
            details = (self.message or {}).get("stop_details")
            category = details.get("category") if isinstance(details, dict) else None
            return "模型拒绝回答" + (f"（{str(category)[:40]}）" if category else "")
        if not self.text:
            return "输出额度被思考用尽，没有正文" if self.stop_reason == "max_tokens" else "响应中没有正文"
        return None

    @property
    def transformations(self) -> list[dict] | None:
        """The binding diagnostics, or None when the endpoint sent none."""
        value = (self.message or {}).get("input_transformations")
        return [t for t in value if isinstance(t, dict)] if isinstance(value, list) else None


class Session:
    """Sends one request at a time and leaves a gap after every reply. When the
    endpoint is busy the gap grows, and the budget ends the run if it stays so."""

    def __init__(self, client: HTTPClient, key: str, budget: RequestBudget, transcript: Transcript, *, auth: str = "x-api-key", sleep=time.sleep,
                 on_request=None, on_wait=None, pace: float = 0.0):
        self._client = client
        self._key = key
        self._auth = auth
        self._budget = budget
        self._transcript = transcript
        self._sleep = sleep
        self._on_request, self._on_wait = on_request, on_wait
        self._pace = pace
        self._worked = False
        self._answers: dict[str, dict[str, list[str]]] = {}
        self._codes: set[str] = set()
        # Exchanges that got one stock sentence whatever was asked, and the sentence.
        self.stock_answer = ""
        self.canned: set[str] = set()
        # (exchange, failure, whether the second try went through)
        self.failures: list[tuple[str, Failure, bool]] = []
        # Every HTTP attempt, including transient failures and retries, with
        # its request body. Final-reply accounting is not enough for security
        # scans or for usage reported by a failed attempt.
        self.attempts: list[tuple[dict, Reply]] = []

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

    def _send(self, path: str, body: dict, purpose: str, beta: str | None = None, fine: tuple = ()) -> Reply:
        budget = self._budget
        if budget.sent:
            self._pause(self._pace)
        budget.request()
        if self._on_request:
            self._on_request(purpose)
        headers = self._headers(beta)
        log = dict(purpose=purpose, path=self._client.path(path), headers=headers, body=body)
        try:
            response = self._client.post(path, headers, json.dumps(body, ensure_ascii=False).encode(),
                                         max_seconds=budget.remaining_s())
        except OSError as exc:
            failure = from_exception(exc)
            exchange = self._transcript.add(**log, error=f"{type(exc).__name__}: {exc}"[:300], failure=failure)
            self.failures.append((exchange, failure, False))
            reply = Reply(exchange, 0, {}, None, failure=failure)
            self.attempts.append((body, reply))
            return reply
        text = decode(response.body, response.headers.get("content-encoding")).decode("utf-8", "replace")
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
        failure = from_response(response.status, response.headers, message, text)
        if failure and failure.status in fine:  # asked for, so there is nothing to explain
            exchange = self._transcript.add(**log, response=response, text=text)
        else:
            exchange = self._transcript.add(**log, response=response, text=text, failure=failure)
            if failure:
                self.failures.append((exchange, failure, False))
        reply = Reply(exchange, failure.status if failure else response.status, response.headers, message, events,
                      problems, text, response, failure)
        self.attempts.append((body, reply))
        return reply

    def _call(self, path: str, body: dict, purpose: str, beta=None, once=False, fine=(),
              repeat_sample: bool = False, count_refusal: bool = True) -> Reply:
        reply = self._send(path, body, purpose, beta, fine)
        self._watch(reply, body, note_answer=not repeat_sample, count_refusal=count_refusal)
        tried = []
        while self._busy(reply) and (reply.status in LIMITED or not once):
            wait = self._back_off(reply, len(tried))
            tried.append(reply.exchange)
            # Limits are mostly counted by the minute, so a relay that answered
            # before gets one more try, after a full minute.
            tries = 2 if reply.status in LIMITED and self._worked else 1
            if once or len(tried) > tries or self._budget.halted or wait >= self._budget.remaining_s():
                break
            if self._on_wait:
                self._on_wait(f"{reply.failure.name}，{wait:.0f} 秒后重试")
            self._pause(wait)
            reply = self._send(path, body, purpose + "（重试）", beta, fine)
            self._watch(reply, body, note_answer=not repeat_sample, count_refusal=count_refusal)
        if reply.ok and tried:
            self.failures = [(i, f, done or i in tried) for i, f, done in self.failures]
        return reply

    @staticmethod
    def _busy(reply: Reply) -> bool:
        if reply.failure is None or reply.failure.kind in ("blocked", "tls"):
            return False
        return reply.status == 0 or reply.status in TRANSIENT

    def _back_off(self, reply: Reply, tried: int) -> float:
        """Seconds to wait before trying again. Slows everything that follows."""
        try:
            wait = max(1.0, float(reply.headers.get("retry-after", "")))
        except ValueError:
            wait = (60.0 if tried else 10.0) if reply.status in LIMITED else 3.0
        self._budget.note_failure(reply.failure.kind)
        if reply.status in LIMITED:
            self._pace = min(MAX_PACE, max(1.0, self._pace) * 2)
        if wait > MAX_WAIT:
            self._budget.halt(f"中转要求等待 {wait:.0f} 秒", reply.failure.kind)
        return min(wait, MAX_WAIT)

    def _watch(self, reply: Reply, body: dict, note_answer: bool = True, count_refusal: bool = True) -> None:
        """Notice a refusal, and a relay that locks the key half way: what
        fails after that says nothing about the feature being tried."""
        if reply.ok:
            self._worked = True
            self._budget.note_success()
            if note_answer:
                self._note_answer(reply, body)
            if reply.stop_reason == "refusal" and count_refusal:
                self._budget.note_refusal()
        elif reply.status in LOCKED and self._worked:
            simple = {"model": body.get("model"), "max_tokens": 16,
                      "messages": [{"role": "user", "content": "Which day comes after Monday?"}]}
            again = self._send("/v1/messages", simple, "Key 状态复查")
            if again.status in LOCKED:
                self._budget.halt(f"检测途中 Key 失效（{again.why()}）", again.failure.kind)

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
            self._budget.halt(f"{len(questions)} 个不同问题得到同一句回答", "stock")
            for exchange in self._transcript.exchanges:
                if exchange["id"] in self.canned:
                    exchange["failure"] = {"kind": "stock", "name": KINDS["stock"].name}
            self.stock_answer = said[:200]

    def messages(self, body: dict, purpose: str, *, beta=None, once=False, fine: tuple = (),
                 repeat_sample: bool = False, count_refusal: bool = True) -> Reply:
        """once: a failure is an expected answer here, so do not try again.
        fine: the statuses that are the right answer to this request.
        repeat_sample: deliberate repeated question, exempt from canned-answer detection.
        count_refusal: security probes can disable this so their refusals stop only that check."""
        return self._call("/v1/messages", body, purpose, beta, once, fine, repeat_sample, count_refusal)
