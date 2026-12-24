"""Longer exchanges: a chat of several rounds, and one long text. These are
where a gateway that rewrites requests or rotates accounts loses things."""

from collections.abc import Iterator

from ..material import ledger, record
from ..session import Reply
from ..verdict import Finding, anomaly, passed, skipped, unknown
from . import Context, tolerance
from .billing import NO_RULE, NO_USAGE, cache_usage

ROUNDS = 4
MARK = {"type": "ephemeral"}
LONG_WORDS = 36_000  # roughly 50 thousand tokens


def run(ctx: Context) -> Iterator[Finding]:
    yield from _chat(ctx)
    yield _long(ctx)


def _chat(ctx: Context) -> list[Finding]:
    """A growing conversation with the session id an agent client sends, which
    some gateways use to pick an account."""
    number, minimum = ctx.token("ORD-", 8), ctx.profile.cache_min
    session = f"user_{ctx.token(length=12).lower()}_session_{ctx.token(length=12).lower()}"
    system = [{"type": "text", "text": ledger(ctx.rng, int((minimum or 1024) * 1.5), ctx.token()), "cache_control": MARK}]
    questions = [f"Hello, my order number is {number}. I will have a question about it shortly.",
                 *(ctx.bank.ask("parcel", ctx.rng, code=ctx.token("PKG-", 8)) for _ in range(ROUNDS - 2)),
                 ctx.bank.ask("recall", ctx.rng)]
    replies: list[Reply] = []
    messages: list[dict] = []
    for turn, question in enumerate(questions, 1):
        block = {"type": "text", "text": question}
        body = ctx.body([{**block, "cache_control": MARK}], max_tokens=2048, system=system, metadata={"user_id": session})
        body["messages"] = messages + body["messages"]
        reply = ctx.target.messages(body, f"连续聊天第 {turn} 轮")
        replies.append(reply)
        if not reply.ok:
            why, evidence = f"聊到第 {turn} 轮没有成功（{reply.why()}）", [r.exchange for r in replies]
            return [unknown(c, why, evidence=evidence) for c in ("cache_multiturn", "history")]
        # Only the text goes back, so a lost thinking block cannot be what
        # breaks the cache. Old breakpoints are dropped: four is the limit.
        messages = messages + [{"role": "user", "content": [block]},
                               {"role": "assistant", "content": [{"type": "text", "text": reply.text or "OK"}]}]
    cache = _chat_cache(replies) if minimum else skipped("cache_multiturn", NO_RULE)
    return [cache, _memory(ctx, replies, number, body)]


def _chat_cache(replies: list[Reply]) -> Finding:
    check, rounds = "cache_multiturn", [cache_usage(r) for r in replies]
    later = ROUNDS - 1
    hits = sum(1 for u in rounds[1:] if u["read"])
    kw = dict(basis="documented", evidence=[r.exchange for r in replies], observed={"rounds": rounds, "hits": hits},
              expected={"hits": later})
    if not any(r.total_input for r in replies):
        return unknown(check, NO_USAGE, **kw)
    if hits == later:
        return passed(check, f"后 {later} 轮都用上了缓存", **kw)
    if not any(u["write"] or u["read"] for u in rounds):
        return anomaly(check, "minor", "从头到尾都没有缓存", **kw)
    return anomaly(check, "major" if hits < later / 2 else "minor",
                   f"后 {later} 轮里只有 {hits} 轮用上了缓存，其余的按原价重算", **kw)


def _memory(ctx: Context, replies: list[Reply], number: str, body: dict) -> Finding:
    check, reply, evidence = "history", replies[-1], [replies[0].exchange, replies[-1].exchange]
    if number in reply.text:
        return passed(check, "还记得第一轮说的订单号", evidence=evidence)
    blocked = reply.no_answer()
    if blocked:
        return unknown(check, blocked, evidence=evidence)
    kw = dict(observed={"reply": reply.text[:200]}, expected={"contains": number}, evidence=evidence)
    if ctx.official:
        control = ctx.official.messages(body, "官方对照：连续聊天最后一轮")
        evidence.append(control.exchange)
        if number in control.text:
            return anomaly(check, "major", "忘了第一轮说的订单号，发给官方就记得", basis="official_live", **kw)
    return unknown(check, "没说出第一轮的订单号，但没有别的证据", **kw)


def _long(ctx: Context) -> Finding:
    check, labels = "long_context", [ctx.token("PLT-", 6) for _ in range(3)]
    lines, count = [f"Stock notes {ctx.token()}"], 0
    while count < LONG_WORDS:
        lines.append(record(ctx.rng))
        count += len(lines[-1].split())
    for share, label in zip((0.03, 0.5, 0.97), labels):
        lines[int(len(lines) * share)] += f" The pallet label is {label}."
    body = ctx.body("\n".join(lines) + "\n\n" + ctx.bank.ask("records", ctx.rng), max_tokens=4096)
    reply = ctx.target.messages(body, "读一篇长文章")
    evidence, expected = [reply.exchange], None
    if not reply.ok:
        if reply.status in (400, 413):
            return anomaly(check, "major", f"约 5 万 token 就被拒绝了（{reply.why()}），官方能接受的长得多",
                           basis="documented", evidence=evidence)
        return unknown(check, f"请求没有成功（{reply.why()}）", evidence=evidence)
    if ctx.official:
        expected, exchange = ctx.official.count_tokens(body, "官方计数：长文章")
        evidence.append(exchange)
    found = [label for label in labels if label in reply.text]
    kw = dict(observed={"input_tokens": reply.total_input, "found": len(found)}, evidence=evidence,
              expected={"input_tokens": expected, "found": 3}, basis="official_live" if expected else "heuristic")
    # A word is at least one token, whatever the tokenizer.
    floor = expected - tolerance(expected) if expected else count
    if 0 < reply.total_input < floor:
        lost = "、".join(p for p, label in zip(("开头", "中间", "结尾"), labels) if label not in found)
        return anomaly(check, "major", f"发了{f' {expected}' if expected else f'至少 {count}'} 个 token，只收到 {reply.total_input} 个"
                                       + (f"，{lost}没读到" if lost else ""), **kw)
    if len(found) == 3:
        return passed(check, "开头、中间、结尾都读到了", **kw)
    return unknown(check, reply.no_answer() or f"长度没少，但 3 处只找到 {len(found)} 处，可能是它漏看了", **kw)
