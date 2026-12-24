"""Trying one documented capability and judging the outcome fairly.

"The relay failed" is not evidence on its own: our request may be wrong, or
the rule may have changed since it was written down. With an official key,
a failure is therefore repeated against the official API, and only a request
that works there counts against the relay.
"""

from collections.abc import Callable
from dataclasses import dataclass, field

from ..session import TRANSIENT, Reply, Session
from ..verdict import Finding, anomaly, passed, unknown
from . import Context


@dataclass
class Outcome:
    """works: True, False, or None when this reply cannot tell."""
    works: bool | None
    detail: str
    observed: dict = field(default_factory=dict)
    refused: bool = False


@dataclass
class Attempt:
    check: str
    purpose: str
    body: dict
    judge: Callable[[Reply], Outcome]
    # False: a refusal may have other causes (a feature the account must
    # switch on), so without an official control it decides nothing.
    sure: bool = True


def yes(detail: str, **observed) -> Outcome:
    return Outcome(True, detail, observed)


def no(detail: str, **observed) -> Outcome:
    return Outcome(False, detail, observed)


def unsure(detail: str, **observed) -> Outcome:
    return Outcome(None, detail, observed)


def refusal(reply: Reply) -> Outcome | None:
    """An outcome for a request that failed outright, None if it went through."""
    if reply.ok:
        if reply.stop_reason == "refusal":
            return unsure(reply.no_answer() or "模型拒绝回答")
        return None
    clear = 400 <= reply.status < 500 and reply.status not in TRANSIENT + (401, 402)
    return Outcome(False if clear else None, f"{'被拒绝' if clear else '请求没有成功'}（{reply.why()}）",
                   {"status": reply.status}, refused=clear)


def perform(session: Session, attempt: Attempt, purpose: str) -> tuple[Outcome, str]:
    reply = session.messages(attempt.body, purpose)
    return refusal(reply) or attempt.judge(reply), reply.exchange


def attempt_one(ctx: Context, attempt: Attempt) -> Finding:
    outcome, exchange = perform(ctx.target, attempt, attempt.purpose)
    kw = dict(observed=outcome.observed, evidence=[exchange])
    if outcome.works:
        return passed(attempt.check, outcome.detail, **kw)
    if outcome.works is None:
        return unknown(attempt.check, outcome.detail, **kw)
    if ctx.official:
        control, exchange = perform(ctx.official, attempt, f"官方对照：{attempt.purpose}")
        kw["evidence"].append(exchange)
        if control.works:
            return anomaly(attempt.check, "minor", f"{outcome.detail}，发给官方是正常的", basis="official_live", **kw)
        return unknown(attempt.check, f"{outcome.detail}，但官方这次也没有成功", **kw)
    if outcome.refused and attempt.sure:
        return anomaly(attempt.check, "minor", f"{outcome.detail}，官方是支持的", basis="documented", **kw)
    return unknown(attempt.check, f"{outcome.detail}。没有官方 Key 可以对比，先不下结论", **kw)
