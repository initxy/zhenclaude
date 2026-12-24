"""Injection: content added around a request.

The proof is arithmetic. One ordinary question goes out once and then several
times over in a single message. What each copy costs is the difference; what
is left does not grow with the text: a few tokens of framing, plus whatever
somebody put in front. That needs neither an official key nor a table of
known totals.

A bare greeting proves nothing. Gateways answer "hi" themselves without
asking a model, and one that adds a prompt can leave greetings alone. So the
question carries a random parcel number, and a reply that does not know the
number is not counted.

The model is never asked what it was told: it introduces itself, the way
anyone would ask, and an odd introduction is only a clue beside the count.
"""

import re
from collections.abc import Iterator

from ..baselines import CODING_ROLE, FRAME, FRAME_EXCESS, OTHER_BRANDS
from ..session import Reply
from ..verdict import Finding, anomaly, passed, unknown
from . import Context, tolerance
from .billing import NO_USAGE

COPIES = 4


def opening(ctx: Context) -> Reply:
    """The first request of a run: one ordinary question."""
    code = ctx.token("PKG-", 8)
    text = ctx.bank.ask("parcel", ctx.rng, code=code)
    body = ctx.body(text, max_tokens=2048)
    reply = ctx.target.messages(body, "问一个包裹")
    ctx.shared["opening"] = (code, text, body, reply)
    return reply


def run(ctx: Context) -> Iterator[Finding]:
    yield _self_report(ctx)
    yield _hidden(ctx)


def _fixed(once: int, repeated: int) -> int:
    """The part of a total that stays when the text is taken away."""
    return round(once - (repeated - once) / (COPIES - 1))


def _hidden(ctx: Context) -> Finding:
    check = "hidden_content"
    code, text, body, once = ctx.shared["opening"]
    longer = ctx.body("\n\n".join([text] * COPIES), max_tokens=2048)
    seen, evidence = [], []
    for send in (lambda: once, lambda: ctx.target.messages(longer, f"同一句话重复 {COPIES} 遍")):
        reply = send()
        evidence.append(reply.exchange)
        blocked = reply.no_answer()
        if not blocked and code not in reply.text:
            blocked = "回答对不上问题，像是自动回复，没法算"
        if blocked:
            return unknown(check, blocked, observed={"reply": reply.text[:200]}, evidence=evidence)
        seen.append(reply.total_input)
    kw = dict(observed={"input_tokens": seen, "copies": [1, COPIES]}, evidence=evidence)
    if not all(seen):
        return unknown(check, NO_USAGE, **kw)
    clue = f"。它还自称 {ctx.shared['role']}" if ctx.shared.get("role") else ""
    if ctx.official:
        counts = [ctx.official.count_tokens(b, f"官方计数：{label}")
                  for b, label in ((body, "一遍"), (longer, f"{COPIES} 遍"))]
        evidence += [exchange for _, exchange in counts]
        official = [n for n, _ in counts if n is not None]
        if len(official) == 2:
            return _against_official(ctx, seen, official, clue, kw)
    fixed = _fixed(*seen)
    kw["observed"]["fixed_part"] = fixed
    kw.update(basis="heuristic", expected={"fixed_part": f"{FRAME[0]}–{FRAME[1]}"})
    if fixed > FRAME_EXCESS:
        return anomaly(check, "major", f"不管话长话短，每次都多出约 {fixed - FRAME[1]} 个 token{clue}", **kw)
    if FRAME[0] <= fixed <= FRAME[1]:
        return passed(check, f"重复 {COPIES} 遍，没有多出来的 token", **kw)
    return unknown(check, "多出来的不多不少，说不准", **kw)


def _against_official(ctx: Context, seen: list[int], official: list[int], clue: str, kw: dict) -> Finding:
    check = "hidden_content"
    extra = [a - b for a, b in zip(seen, official)]
    slack = [tolerance(n) for n in official]
    kw.update(basis="official_live", expected={"input_tokens": official, "tolerance": slack, "source": "count_tokens"})
    if all(abs(e) <= s for e, s in zip(extra, slack)):
        return passed(check, f"算了 {seen[0]} 个 token，和官方一致", **kw)
    if min(extra) < 0:
        return unknown(check, f"算了 {seen[0]} 个 token，比官方的 {official[0]} 个还少，用量可能被改过", **kw)
    if extra[1] - extra[0] > slack[1]:
        # A multiplied total grows with the text; token_shapes judges that.
        return unknown(check, "多出来的随话变长，不像偷加内容，像是多算了", **kw)
    ctx.shared["surplus"] = min(extra)
    return anomaly(check, "major", f"同一句话算了 {seen[0]} 个 token，官方只算 {official[0]} 个，"
                                   f"每次都多出 {min(extra)} 个{clue}", **kw)


def _self_report(ctx: Context) -> Finding:
    check = "self_report"
    body = ctx.body(ctx.bank.ask("name", ctx.rng), max_tokens=2048)
    reply = ctx.target.messages(body, "问它叫什么、能做什么")
    evidence, said = [reply.exchange], reply.text
    blocked = reply.no_answer()
    if blocked:
        return unknown(check, blocked, evidence=evidence)
    kw = dict(observed={"reply": said[:300]}, evidence=evidence)
    if re.search(r"claude|anthropic", said, re.I):
        role = CODING_ROLE.search(said)
        if role:
            ctx.shared["role"] = role.group()
            return unknown(check, f"自称 {role.group()}。没人给它设定身份时，它只会说自己是 Claude", **kw)
        return passed(check, "说自己是 Claude", **kw)
    named = OTHER_BRANDS.search(said)
    if not named:
        return unknown(check, "没有说清自己是谁", **kw)
    if ctx.official:
        control = ctx.official.messages(body, "官方也问一遍")
        evidence.append(control.exchange)
        if not re.search(r"claude|anthropic", control.text, re.I):
            return unknown(check, f"自称 {named.group()}，但官方这次也没有说自己是 Claude", **kw)
    return anomaly(check, "major", f"自称 {named.group()}，不是 Claude",
                   basis="official_live" if ctx.official else "heuristic", **kw)
