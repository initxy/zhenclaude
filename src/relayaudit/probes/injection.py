"""Injection: content added around a request.

The proof is arithmetic. One ordinary question goes out once and then several
times over in a single message. What each copy costs is the difference; what
is left does not grow with the text: a few tokens of framing, plus whatever
somebody put in front. That needs no table of known totals.

A bare greeting proves nothing. Gateways answer "hi" themselves without
asking a model, and one that adds a prompt can leave greetings alone. So the
question carries a random parcel number, and a reply that does not know the
number is not counted.

The model is never asked what it was told: it introduces itself, the way
anyone would ask, and an odd introduction is only a clue beside the count.
"""

import re
from collections.abc import Iterator

from ..baselines import CODING_ROLE, FRAME, FRAME_EXCESS, FRAME_TYPICAL, OTHER_BRANDS
from ..session import Reply
from ..verdict import Finding, anomaly, passed, unknown
from . import Context
from .billing import NO_USAGE

COPIES = 4


def opening(ctx: Context) -> Reply:
    """The first request of a run: one ordinary question."""
    code = ctx.token("PKG-", 8)
    text = ctx.bank.ask("parcel", ctx.rng, code=code)
    reply = ctx.target.messages(ctx.body(text, max_tokens=2048), "隐藏提示词 · 1 份")
    ctx.shared["opening"] = (code, text, reply)
    return reply


def run(ctx: Context) -> Iterator[Finding]:
    yield _self_report(ctx)
    yield _hidden(ctx)


def _hidden(ctx: Context) -> Finding:
    check = "hidden_content"
    code, text, once = ctx.shared["opening"]
    longer = ctx.body("\n\n".join([text] * COPIES), max_tokens=2048)
    seen, evidence = [], []
    for send in (lambda: once, lambda: ctx.target.messages(longer, f"隐藏提示词 · {COPIES} 份")):
        reply = send()
        evidence.append(reply.exchange)
        blocked = reply.no_answer()
        if not blocked and code not in reply.text:
            blocked = "回答与问题无关，不能用于计量"
        if blocked:
            return unknown(check, blocked, observed={"reply": reply.text[:200]}, evidence=evidence)
        seen.append(reply.total_input)
    kw = dict(observed={"input_tokens": seen, "copies": [1, COPIES]}, evidence=evidence)
    if not all(seen):
        return unknown(check, NO_USAGE, **kw)
    fixed = round(seen[0] - (seen[1] - seen[0]) / (COPIES - 1))
    kw["observed"]["fixed_part"] = fixed
    kw.update(basis="measured", expected={"fixed_part": f"{FRAME[0]}–{FRAME[1]}"})
    detail = f"固定开销 {fixed} token（{seen[0]} → {seen[1]}）"
    if fixed > FRAME_EXCESS:
        ctx.shared["surplus"] = fixed - FRAME_TYPICAL
        role = ctx.shared.get("role")
        return anomaly(check, "major", detail + (f"；自述为 {role}" if role else ""), **kw)
    if FRAME[0] <= fixed <= FRAME[1]:
        return passed(check, detail, **kw)
    return unknown(check, f"{detail}，处于临界范围", **kw)


def _self_report(ctx: Context) -> Finding:
    check = "self_report"
    reply = ctx.target.messages(ctx.body(ctx.bank.ask("name", ctx.rng), max_tokens=2048), "身份自述")
    evidence, said = [reply.exchange], reply.text
    blocked = reply.no_answer()
    if blocked:
        return unknown(check, blocked, evidence=evidence)
    kw = dict(observed={"reply": said[:300]}, evidence=evidence)
    if re.search(r"claude|anthropic", said, re.I):
        role = CODING_ROLE.search(said)
        if role:
            ctx.shared["role"] = role.group()
            return unknown(check, f"自述为 {role.group()}，疑似附加了身份提示词", **kw)
        return passed(check, "自述为 Claude", **kw)
    named = OTHER_BRANDS.search(said)
    if not named:
        return unknown(check, "回答中没有说明身份", **kw)
    # A relay may add an identity prompt, but the model may also describe
    # itself incorrectly. This is a lead, not proof of model substitution.
    return anomaly(check, "minor", f"自述为 {named.group()}；需结合型号、签名或计量证据判断", basis="heuristic", **kw)
