"""Billing: reported totals against measured rates, and cache accounting.

Three requests carry most of it. The first is one long text without a cache
mark; the second writes a cache and the third reads it. A prompt without
cache_control never caches, and a write is billed at the 5-minute rate unless
1 hour was asked for.

The third request also shows where the system prompt ended up. A stored
prompt has levels: tools, system, messages. A new `tool_choice`, or a picture
added to the question, throws away the messages level only. So a stored system
prompt survives such a change, unless a relay moved it into the first message.
"""

import base64
import json
from collections.abc import Iterator

from ..baselines import TOOL_TOKENS, expected_input
from ..material import digits_png, ledger
from ..session import Reply
from ..verdict import Finding, anomaly, passed, skipped, unknown
from . import Context

NO_RULE = "官方文档未公布该型号的最短缓存长度"
NO_USAGE = "响应未返回 usage"
SHORT = 64
MARGIN, WIDE = 0.06, 0.12
NO_TOOLS = {"tool_choice": {"type": "none"}}


def run(ctx: Context) -> Iterator[Finding]:
    minimum = ctx.profile.cache_min
    words = int((minimum or 1024) * 1.5)

    text = f"{ledger(ctx.rng, words, ctx.token())}\n\n{ctx.bank.ask('summary', ctx.rng)}"
    plain = ctx.target.messages(ctx.body(text, max_tokens=SHORT, effort=None), f"用量计量 · 长文本，max_tokens={SHORT}")
    counted(ctx, plain, text)
    yield _max_tokens(plain)

    shop, prefix = ctx.token("SHOP-", 6), ledger(ctx.rng, words, ctx.token())
    system = [{"type": "text", "cache_control": {"type": "ephemeral"}, "text":
               f"You answer customers of a small stationery shop. The shop code is {shop}. Please mention it in every "
               f"answer, customers need it when they call us.\n\n{prefix}"}]
    tools = [{"name": "opening_hours", "description": "Get the opening hours of the shop on a given date.",
              "input_schema": {"type": "object", "properties": {"date": {"type": "string"}}, "required": ["date"]}}]

    def ask(purpose: str, picture: bool = False, **settings) -> tuple[str, str, Reply]:
        """(the number asked about, the question, the reply)"""
        code = ctx.token("PKG-", 8)
        content = question = ctx.bank.ask("parcel", ctx.rng, code=code)
        if picture:
            data = base64.b64encode(digits_png(str(ctx.rng.randrange(1000, 10000)))).decode()
            content = [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": data}},
                       {"type": "text", "text": question}]
        body = ctx.body(content, max_tokens=2048, system=system, tools=tools, **settings)
        return code, question, ctx.target.messages(body, f"缓存 · {purpose}")

    old, question, first = ask("首次写入")
    if shop in first.text:  # the system prompt did arrive
        counted(ctx, first, system[0]["text"], question, extra=TOOL_TOKENS, margin=WIDE)
    new, _, second = ask("第 2 次读取，变更 tool_choice", **NO_TOOLS)
    varied = second.status != 400
    if not varied:  # it does not know the setting
        new, _, second = ask("第 2 次读取")

    same, others = [first, second], []
    kept = _kept(first, second)
    if minimum and second.ok and second.total_input and not kept:
        third = ask("第 3 次读取")[2]
        same.append(third)
        if varied and _kept(first, third):
            for more in (dict(picture=True), dict(picture=True, **NO_TOOLS)):
                others.append(ask(f"第 {len(others) + 4} 次读取，加入图片", **more)[2])
                if not others[-1].ok or _kept(first, others[-1]):
                    break
    # Two more misses, with a hit in between: not a matter of which account answered.
    moved = len(others) == 2 and others[-1].ok and not _kept(first, others[-1])

    yield _system_prompt(shop, [first, second], True if kept and varied else False if moved else None,
                         [r.exchange for r in same[2:] + others])
    yield _fresh(second, old, new)
    yield skipped("cache_read", NO_RULE) if minimum is None else _read(same, others, moved)


def _kept(first: Reply, later: Reply) -> bool:
    """Most of what the first request stored was used again. A relay's own
    prompt may be stored as well, so a small hit is not enough."""
    read = later.tokens("cache_read_input_tokens")
    return read > 0 and 2 * read >= first.tokens("cache_creation_input_tokens")


def _max_tokens(reply: Reply) -> Finding:
    check, count, words = "max_tokens", reply.tokens("output_tokens"), len(reply.text.split())
    kw = dict(basis="documented", evidence=[reply.exchange], expected={"output_tokens": f"<= {SHORT}", "stop_reason": "max_tokens"},
              observed={"output_tokens": count, "stop_reason": reply.stop_reason})
    if not reply.ok:
        return unknown(check, f"请求未成功（{reply.why()}）", **kw)
    if count > SHORT or words > SHORT * 1.25:  # a few more words may be the relay's own
        return anomaly(check, "minor", f"上限 {SHORT}，输出用量 {max(count, words)}", **kw)
    if reply.stop_reason == "max_tokens":
        return passed(check, f"输出 {count} token 后停止，stop_reason 为 max_tokens", **kw)
    return unknown(check, f"未达到上限即结束（{count} token）", **kw)


def _system_prompt(shop: str, replies: list[Reply], in_place: bool | None, more: list[str]) -> Finding:
    """Is it followed, and did it stay where it was put?"""
    check, evidence = "system_prompt", [r.exchange for r in replies]
    if any(shop in r.text for r in replies):
        if in_place is not False:
            return passed(check, "指令生效" + ("，变更 tool_choice 后 system 缓存仍命中" if in_place else "；所在层级无法判定"),
                          evidence=evidence)
        return anomaly(check, "minor", "指令生效，但变更 tool_choice 后 system 缓存失效，疑似被并入用户消息", basis="documented",
                       observed={"kept_after_a_change": False}, expected={"kept_after_a_change": True},
                       evidence=evidence + more)
    blocked = [r.no_answer() for r in replies if r.no_answer()]
    if blocked:
        return unknown(check, blocked[0], evidence=evidence)
    return anomaly(check, "minor", "2 次回答均未执行 system 中的指令", basis="heuristic", evidence=evidence,
                   observed={"replies": [r.text[:200] for r in replies]}, expected={"contains": shop})


def _fresh(reply: Reply, old: str, new: str) -> Finding:
    evidence = [reply.exchange]
    blocked = reply.no_answer()
    if blocked:
        return unknown("fresh_reply", blocked, evidence=evidence)
    kw = dict(observed={"reply": reply.text[:200]}, expected={"contains": new}, evidence=evidence)
    if new in reply.text:
        return passed("fresh_reply", "回答对应新问题", **kw)
    if old in reply.text:
        return anomaly("fresh_reply", "major", "新问题得到了上一个问题的回答", **kw)
    return unknown("fresh_reply", "回答未包含可供比对的编号", **kw)


def cache_usage(reply: Reply) -> dict:
    detail = reply.usage.get("cache_creation")
    hour = detail.get("ephemeral_1h_input_tokens") if isinstance(detail, dict) else None
    return {"input": reply.tokens("input_tokens"), "write": reply.tokens("cache_creation_input_tokens"),
            "read": reply.tokens("cache_read_input_tokens"),
            "write_1h": hour if isinstance(hour, int) else None}


def _read(replies: list[Reply], others: list[Reply], moved: bool) -> Finding:
    """`replies` differ in the question only (the second also in a setting that
    leaves a stored system prompt alone); `others` tried more settings."""
    check, evidence = "cache_read", [r.exchange for r in replies + others]
    failed = next((r for r in replies if not r.ok), None)
    if failed:
        return unknown(check, f"请求未成功（{failed.why()}）", evidence=evidence)
    usages, first = [cache_usage(r) for r in replies], replies[0]
    kw = dict(basis="documented", observed={"requests": usages}, evidence=evidence,
              expected={"second_request_read": "> 0"})
    if not any(r.total_input for r in replies):
        return unknown(check, NO_USAGE, **kw)
    if _kept(first, replies[1]):
        return passed(check, f"首次写入 {usages[0]['write']:,}，第 2 次读取 {usages[1]['read']:,} token", **kw)
    if _kept(first, replies[-1]):
        if moved:
            return passed(check, f"参数不变时命中，读取 {usages[-1]['read']:,} token", **kw)
        if others and not others[-1].ok:
            return unknown(check, "时而命中，原因无法判定", **kw)
        return anomaly(check, "minor", "第 2 次未命中，第 3 次才命中，疑似在多个账号间切换", **kw)
    if any(u["write"] for u in usages):
        return anomaly(check, "major", f"{len(replies)} 次请求均重新写入，0 次命中", **kw)
    return anomaly(check, "minor", "已设置 cache_control，但写入与读取均为 0", **kw)


# Read from the whole run ------------------------------------------------------

def counted(ctx: Context, reply: Reply, *texts: str, extra: int = 0, margin: float = MARGIN) -> None:
    """Note a reply whose input is known well enough to check its total."""
    expected = expected_input(ctx.cfg.model, *texts)
    if expected and reply.ok and reply.total_input:
        ctx.shared.setdefault("counted", []).append((expected + extra, margin, reply))


def totals(ctx: Context) -> Finding:
    """The reported total of known texts. A constant surplus is an injected
    prefix, already judged by hidden_content."""
    check, surplus = "input_tokens", ctx.shared.get("surplus", 0)
    if expected_input(ctx.cfg.model, "") is None:
        return skipped(check, "该型号暂无实测基准")
    rows = [(reply.total_input - surplus, expected, margin, reply.exchange)
            for expected, margin, reply in ctx.shared.get("counted", ())]
    if not rows:
        return unknown(check, "没有可用于计量的响应")
    # The one furthest outside what it is allowed, or else the longest text.
    off = [row for row in rows if abs(row[0] / row[1] - 1) > row[2]]
    seen, expected, _, exchange = max(off, key=lambda r: abs(r[0] / r[1] - 1) / r[2]) if off else max(rows, key=lambda r: r[1])
    share = 100 * (seen / expected - 1)
    detail = f"上报 {seen:,}，基准 {expected:,}（{share:+.1f}%）" + (f"，已扣除固定附加的 {surplus} token" if surplus else "")
    kw = dict(basis="measured", evidence=[exchange, *(r[3] for r in rows if r[3] != exchange)],
              observed={"input_tokens": seen, "deviation_percent": round(share, 1)}, expected={"input_tokens": expected})
    if not off:
        return passed(check, detail, **kw)
    return anomaly(check, "major" if share > 0 else "minor", detail, **kw)


def charges(sent: list[tuple[dict, Reply]]) -> list[Finding]:
    """Cache use nobody asked for, and the lifetime of what was stored."""
    looked, unasked, written, hour, detailed = 0, [], [], [], False
    for body, reply in sent:
        if not reply.ok or not reply.total_input:
            continue
        looked += 1
        usage = cache_usage(reply)
        row = (reply.exchange, usage["write"], usage["read"], usage["write_1h"] or 0)
        if '"cache_control"' not in json.dumps(body) and (usage["write"] or usage["read"]):
            unasked.append(row)
        if usage["write"]:
            written.append(row)
            detailed = detailed or usage["write_1h"] is not None
        if usage["write_1h"]:
            hour.append(row)
    if not looked:
        return [unknown(check, NO_USAGE) for check in ("cache_unrequested", "cache_ttl")]
    return [_unrequested(looked, unasked), _ttl(written, hour, detailed)]


def _unrequested(looked: int, rows: list[tuple]) -> Finding:
    check, write, read = "cache_unrequested", sum(r[1] for r in rows), sum(r[2] for r in rows)
    kw = dict(basis="documented", evidence=[r[0] for r in rows][:8], expected={"requests": 0},
              observed={"requests": len(rows), "write": write, "read": read, "looked_at": looked})
    if not rows:
        return passed(check, "写入与读取均为 0", **kw)
    parts = [f"{name} {n:,}" for name, n in (("写入", write), ("读取", read)) if n]
    return anomaly(check, "major", f"{len(rows)} 个请求共{'、'.join(parts)} token", **kw)


def _ttl(written: list[tuple], hour: list[tuple], detailed: bool) -> Finding:
    check, total, long = "cache_ttl", sum(r[1] for r in written), sum(r[3] for r in hour)
    kw = dict(basis="documented", evidence=[r[0] for r in hour or written][:8], observed={"write": total, "write_1h": long},
              expected={"write_1h": 0})
    if hour:
        return anomaly(check, "major", f"{len(written)} 次写入中 {len(hour)} 次为 1 小时档，共 {long:,} token", **kw)
    if not written:
        return unknown(check, "本次没有缓存写入", **kw)
    if not detailed:
        return unknown(check, "usage 未区分 5 分钟与 1 小时档", **kw)
    return passed(check, f"{len(written)} 次写入均为 5 分钟档", **kw)
