"""Longer exchanges: a chat of several rounds, and one long text. These are
where a gateway that rewrites requests or rotates accounts loses things."""

from collections.abc import Iterator

from ..baselines import expected_input
from ..material import ledger, record
from ..session import Reply
from ..verdict import Finding, anomaly, passed, skipped, unknown
from . import Context
from .billing import NO_RULE, NO_USAGE, cache_usage, counted

ROUNDS = 4
MARK = {"type": "ephemeral"}
LONG_WORDS = 36_000  # about 65 thousand tokens, 50 thousand on older models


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
        reply = ctx.target.messages(body, f"多轮对话 · 第 {turn} 轮")
        replies.append(reply)
        if turn == 1:
            counted(ctx, reply, system[0]["text"], question)
        if not reply.ok:
            why, evidence = f"第 {turn} 轮请求未成功（{reply.why()}）", [r.exchange for r in replies]
            return [unknown(c, why, evidence=evidence) for c in ("cache_multiturn", "history")]
        # Only the text goes back, so a lost thinking block cannot be what
        # breaks the cache. Old breakpoints are dropped: four is the limit.
        messages = messages + [{"role": "user", "content": [block]},
                               {"role": "assistant", "content": [{"type": "text", "text": reply.text or "OK"}]}]
    cache = _chat_cache(replies) if minimum else skipped("cache_multiturn", NO_RULE)
    return [cache, _memory(replies, number, messages[:-2])]


def _chat_cache(replies: list[Reply]) -> Finding:
    check, rounds = "cache_multiturn", [cache_usage(r) for r in replies]
    later = ROUNDS - 1
    hits = sum(1 for u in rounds[1:] if u["read"])
    kw = dict(basis="documented", evidence=[r.exchange for r in replies], observed={"rounds": rounds, "hits": hits},
              expected={"hits": later})
    if not any(r.total_input for r in replies):
        return unknown(check, NO_USAGE, **kw)
    if hits == later:
        return passed(check, f"第 2–{ROUNDS} 轮全部命中", **kw)
    if not any(u["write"] or u["read"] for u in rounds):
        return anomaly(check, "minor", "已设置 cache_control，但写入与读取均为 0", **kw)
    return anomaly(check, "major" if hits < later / 2 else "minor", f"第 2–{ROUNDS} 轮命中 {hits}/{later}", **kw)


def _memory(replies: list[Reply], number: str, history: list[dict]) -> Finding:
    """A model may overlook something, so a poor answer alone decides nothing.
    But every earlier round has to show in the number of input tokens."""
    check, reply, evidence = "history", replies[-1], [replies[0].exchange, replies[-1].exchange]
    if number in reply.text:
        return passed(check, "第 4 轮正确引用首轮订单号", evidence=evidence)
    kw = dict(observed={"reply": reply.text[:200], "input_tokens": [r.total_input for r in replies]},
              expected={"contains": number}, evidence=evidence)
    start = replies[0].total_input
    # The first question is part of both rounds. No tokenizer needs more than
    # six characters a token for text like this.
    added = sum(len(m["content"][0]["text"]) for m in history[1:]) // 6
    if start and reply.total_input and reply.total_input < start + added:
        return anomaly(check, "major", f"未引用首轮订单号，且输入用量没有随历史增长（首轮 {start:,}，第 4 轮 {reply.total_input:,}）", **kw)
    return unknown(check, reply.no_answer() or "未引用首轮订单号，但输入用量正常", **kw)


def _long(ctx: Context) -> Finding:
    check, labels = "long_context", [ctx.token("PLT-", 6) for _ in range(5)]
    words = round(LONG_WORDS * ctx.cfg.context_tokens / 65_000)
    lines, count = [f"Stock notes {ctx.token()}"], 0
    while count < words:
        lines.append(record(ctx.rng))
        count += len(lines[-1].split())
    for share, label in zip((0.03, 0.15, 0.5, 0.85, 0.97), labels):
        lines[int(len(lines) * share)] += f" The pallet label is {label}."
    text = "\n".join(lines) + "\n\n" + ctx.bank.ask("records", ctx.rng)
    reply = ctx.target.messages(ctx.body(text, max_tokens=4096), "长上下文 · 检索 3 处标签")
    evidence, expected = [reply.exchange], expected_input(ctx.cfg.model, text)
    # Without a measured rate: a word is one token or more, whatever the tokenizer.
    floor = int(expected * 0.9) if expected else count
    if not reply.ok:
        if reply.status in (400, 413):
            return anomaly(check, "minor", f"约 {(expected or count) / 10_000:.1f} 万 token 的请求{reply.failure.answered()}；可能超过该型号或网关上限", basis="documented", evidence=evidence)
        return unknown(check, f"请求未成功（{reply.why()}）", evidence=evidence)
    found = [label for label in labels if label in reply.text]
    kw = dict(observed={"input_tokens": reply.total_input, "found": len(found), "target_tokens": ctx.cfg.context_tokens}, evidence=evidence,
              expected={"input_tokens": f">= {floor}", "found": len(labels)}, basis="measured" if expected else "heuristic")
    if len(found) == len(labels):
        counted(ctx, reply, text)
        return passed(check, f"5 个深度位置的标签全部找到，输入 {reply.total_input:,} token", **kw)
    if 0 < reply.total_input < floor:
        lost = "、".join(p for p, label in zip(("首部", "前部", "中部", "后部", "尾部"), labels) if label not in found)
        return anomaly(check, "major", f"应不少于 {floor:,} token，仅收到 {reply.total_input:,}；{lost}标签缺失", **kw)
    return unknown(check, reply.no_answer() or f"输入用量正常，但标签仅找到 {len(found)}/{len(labels)}", **kw)
