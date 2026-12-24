"""Billing: token totals against the official counter, and cache accounting.

Three requests carry seven checks. The first is long, has a system prompt and
a tool and asks for no cache; the second writes a cache and the third reads
it. Cache rules need no official key: a prompt without cache_control never
caches, and a write is billed at the 5-minute rate unless 1 hour was asked for.

The third request also shows where the system prompt ended up. A stored
prompt has levels: tools, system, messages. A new `tool_choice`, or a picture
added to the question, throws away the messages level only. So a stored system
prompt survives such a change, unless a relay moved it into the first message.
"""

import base64
import json
from collections.abc import Iterator

from ..material import digits_png, ledger
from ..session import Reply
from ..verdict import Finding, anomaly, passed, skipped, unknown
from . import Context, tolerance

NEEDS_KEY = "需要官方 Key 才能比较"
NO_RULE = "官方没有公布这个型号多长才会缓存"
NO_USAGE = "返回里没有写用量，没法算"
SHORT = 64
NO_TOOLS = {"tool_choice": {"type": "none"}}


def run(ctx: Context) -> Iterator[Finding]:
    minimum = ctx.profile.cache_min
    words = int((minimum or 1024) * 1.5)

    plain = _long_text(ctx, words)
    replies = {"普通": (plain, ctx.target.messages(plain, "一段长文字，回答限制得很短"))}
    yield _max_tokens(replies["普通"][1])

    shop, prefix = ctx.token("SHOP-", 6), ledger(ctx.rng, words, ctx.token())
    system = [{"type": "text", "cache_control": {"type": "ephemeral"}, "text":
               f"You answer customers of a small stationery shop. The shop code is {shop}. Please mention it in every "
               f"answer, customers need it when they call us.\n\n{prefix}"}]
    tools = [{"name": "opening_hours", "description": "Get the opening hours of the shop on a given date.",
              "input_schema": {"type": "object", "properties": {"date": {"type": "string"}}, "required": ["date"]}}]

    def ask(purpose: str, picture: bool = False, **settings) -> tuple[str, dict, Reply]:
        code = ctx.token("PKG-", 8)
        content = ctx.bank.ask("parcel", ctx.rng, code=code)
        if picture:
            data = base64.b64encode(digits_png(str(ctx.rng.randrange(1000, 10000)))).decode()
            content = [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": data}},
                       {"type": "text", "text": content}]
        body = ctx.body(content, max_tokens=2048, system=system, tools=tools, **settings)
        return code, body, ctx.target.messages(body, purpose)

    old, body, first = ask("长文字发第一次")
    replies["写缓存"] = (body, first)
    new, changed, second = ask("长文字发第二次，换个设置", **NO_TOOLS)
    varied = second.status != 400
    if not varied:  # it does not know the setting
        new, changed, second = ask("长文字发第二次")
    replies["读缓存"] = (changed, second)

    same, others = [first, second], []
    kept = _kept(first, second)
    if minimum and second.ok and second.total_input and not kept:
        third = ask("长文字发第三次")[2]
        same.append(third)
        if varied and _kept(first, third):
            for more in (dict(picture=True), dict(picture=True, **NO_TOOLS)):
                others.append(ask(f"长文字发第{'四五'[len(others)]}次，再换个设置", **more)[2])
                if not others[-1].ok or _kept(first, others[-1]):
                    break
    # Two more misses, with a hit in between: not a matter of which account answered.
    moved = len(others) == 2 and others[-1].ok and not _kept(first, others[-1])

    yield _system_prompt(ctx, shop, [body, changed], [first, second], True if kept and varied else False if moved else None,
                         [r.exchange for r in same[2:] + others])
    yield _fresh(second, old, new)
    yield _totals(ctx, replies)
    yield skipped("cache_read", NO_RULE) if minimum is None else _read(same, others, moved)


def _kept(first: Reply, later: Reply) -> bool:
    """Most of what the first request stored was used again. A relay's own
    prompt may be stored as well, so a small hit is not enough."""
    read = later.tokens("cache_read_input_tokens")
    return read > 0 and 2 * read >= first.tokens("cache_creation_input_tokens")


def _long_text(ctx: Context, words: int) -> dict:
    """Many scripts, because another model counts exactly those differently."""
    tool = {"name": ctx.token("parcel_", 5).lower(), "description": "Look up where a parcel is right now.",
            "input_schema": {"type": "object", "properties": {"number": {"type": "string"}}, "required": ["number"]}}
    text = (f"下面几段要放进产品手册，编号 {ctx.token()}。帮我逐条看看有没有错别字，再说说每一条可以怎么改得更清楚：\n"
            "1. 收到包裹后请先检查外箱，如有破损请当场拍照，并在三天之内联系客服处理。\n"
            "2. Bitte bewahren Sie die Rechnung auf. Größe und Farbe können leicht abweichen.\n"
            "3. 雨の日は商品が濡れないように、玄関の中でお受け取りください。\n"
            "4. Пожалуйста, храните коробку до конца гарантийного срока.\n"
            "5. 내일 오후에 택배가 도착할 예정입니다. 수령하실 때 서명을 부탁드립니다.\n"
            "6. سيصل الطرد غدا بعد الظهر، يرجى التوقيع عند الاستلام.\n"
            "7. पार्सल कल दोपहर पहुँचेगा, कृपया प्राप्त करते समय हस्ताक्षर करें।\n"
            f"8. total = sum(row['qty'] * {ctx.rng.randrange(10, 99)} for row in rows if row['paid'])\n"
            f"9. 客服电话 {ctx.rng.randrange(10**10, 10**11)}，周一至周五 9:00—18:00。")
    return ctx.body(text, max_tokens=SHORT, effort=None, tools=[tool],
                    system=f"You help at the front desk of a small shop.\n\n{ledger(ctx.rng, words, ctx.token())}")


def _max_tokens(reply: Reply) -> Finding:
    check, count, words = "max_tokens", reply.tokens("output_tokens"), len(reply.text.split())
    kw = dict(basis="documented", evidence=[reply.exchange], expected={"output_tokens": f"<= {SHORT}"},
              observed={"output_tokens": count, "stop_reason": reply.stop_reason})
    if not reply.ok:
        return unknown(check, f"请求没有成功（{reply.why()}）", **kw)
    if max(count, words) > SHORT:
        return anomaly(check, "minor", f"限制写 {SHORT} 个 token，它写了 {max(count, words)} 个", **kw)
    if reply.stop_reason == "max_tokens":
        return passed(check, "写到限制的长度就停了", **kw)
    return unknown(check, "没写到限制的长度就结束了，看不出来", **kw)


def _system_prompt(ctx: Context, shop: str, bodies: list[dict], replies: list[Reply], in_place: bool | None,
                   more: list[str]) -> Finding:
    """Is it followed, and did it stay where it was put?"""
    check, evidence = "system_prompt", [r.exchange for r in replies]
    if any(shop in r.text for r in replies):
        if in_place is not False:
            tail = "，也还在原来的位置" if in_place else "。有没有被挪过位置，看不出来"
            return passed(check, "照着做了" + tail, evidence=evidence)
        return _moved(ctx, bodies, evidence + more)
    blocked = [r.no_answer() for r in replies if r.no_answer()]
    if blocked:
        return unknown(check, blocked[0], evidence=evidence)
    kw = dict(observed={"replies": [r.text[:200] for r in replies]}, expected={"contains": shop}, evidence=evidence)
    if ctx.official:
        control = ctx.official.messages(bodies[0], "官方对照：系统提示词")
        evidence.append(control.exchange)
        if shop not in control.text:
            return unknown(check, "没有照着做，但官方这次也没有", **kw)
        return anomaly(check, "major", "两次都没有照着做，同样的话发给官方就会照做", basis="official_live", **kw)
    return anomaly(check, "minor", "两次都没有照着做，可能在半路被去掉了", basis="heuristic", **kw)


def _moved(ctx: Context, bodies: list[dict], evidence: list[str]) -> Finding:
    check, what = "system_prompt", "照着做了，但像是被挪进了你说的话里：换个设置再发，它的缓存就没了"
    kw = dict(observed={"kept_after_a_change": False}, expected={"kept_after_a_change": True}, evidence=evidence)
    if not ctx.official:
        return anomaly(check, "minor", f"{what}，按官方的规则应该还在", basis="documented", **kw)
    first, second = (ctx.official.messages(b, f"官方对照：长文字发第{n}次") for b, n in zip(bodies, "一二"))
    evidence += [first.exchange, second.exchange]
    if not (first.ok and _kept(first, second)):
        return passed(check, "照着做了。有没有被挪过位置，看不出来", evidence=evidence)
    return anomaly(check, "major", f"{what}，发给官方就还在", basis="official_live", **kw)


def _fresh(reply: Reply, old: str, new: str) -> Finding:
    evidence = [reply.exchange]
    blocked = reply.no_answer()
    if blocked:
        return unknown("fresh_reply", blocked, evidence=evidence)
    kw = dict(observed={"reply": reply.text[:200]}, expected={"contains": new}, evidence=evidence)
    if new in reply.text:
        return passed("fresh_reply", "换了问题，回答也换了", **kw)
    if old in reply.text:
        return anomaly("fresh_reply", "major", "问的是新问题，给的却是上一次的回答", **kw)
    return unknown("fresh_reply", "回答里没提到包裹号，看不出是新是旧", **kw)


def _totals(ctx: Context, replies: dict[str, tuple[dict, Reply]]) -> Finding:
    """What the relay reports against what the vendor counts. A constant
    surplus is an injected prefix, already judged by hidden_content."""
    check = "token_shapes"
    if not ctx.official:
        return skipped(check, NEEDS_KEY)
    evidence, observed, wanted, wrong = [], {}, {}, []
    surplus = ctx.shared.get("surplus") or 0
    for label, (body, reply) in replies.items():
        if not reply.ok or not reply.total_input:
            continue
        expected, exchange = ctx.official.count_tokens(body, f"官方计数：{label}")
        evidence += [reply.exchange, exchange]
        if expected is None:
            continue
        observed[label], wanted[label] = reply.total_input, expected
        if abs(reply.total_input - surplus - expected) > tolerance(expected):
            wrong.append((abs(reply.total_input - expected), reply.total_input, expected))
    kw = dict(basis="official_live", observed=observed, expected=wanted, evidence=evidence)
    if wrong:
        _, seen, expected = max(wrong)
        return anomaly(check, "major", f"同一段话，它算 {seen} 个，官方算 {expected} 个", **kw)
    if not observed:
        return unknown(check, "没有拿到可以比较的数字", **kw)
    tail = f"（除了每次偷加的 {surplus} 个）" if surplus else ""
    return passed(check, f"对了 {len(observed)} 次，都和官方一致{tail}", **kw)


def cache_usage(reply: Reply) -> dict:
    detail = reply.usage.get("cache_creation")
    hour = detail.get("ephemeral_1h_input_tokens") if isinstance(detail, dict) else None
    return {"input": reply.tokens("input_tokens"), "write": reply.tokens("cache_creation_input_tokens"),
            "read": reply.tokens("cache_read_input_tokens"),
            "write_1h": hour if isinstance(hour, int) else 0}


def _read(replies: list[Reply], others: list[Reply], moved: bool) -> Finding:
    """`replies` differ in the question only (the second also in a setting that
    leaves a stored system prompt alone); `others` tried more settings."""
    check, evidence = "cache_read", [r.exchange for r in replies + others]
    failed = next((r for r in replies if not r.ok), None)
    if failed:
        return unknown(check, f"请求没有成功（{failed.why()}）", evidence=evidence)
    usages, first = [cache_usage(r) for r in replies], replies[0]
    kw = dict(basis="documented", observed={"requests": usages}, evidence=evidence,
              expected={"second_request_read": "> 0"})
    if not any(r.total_input for r in replies):
        return unknown(check, NO_USAGE, **kw)
    if _kept(first, replies[1]):
        return passed(check, f"第二次有 {usages[1]['read']} 个 token 按缓存算", **kw)
    if _kept(first, replies[-1]):
        if moved:
            return passed(check, f"设置不变时用得上，有 {usages[-1]['read']} 个 token 按缓存算", **kw)
        if others and not others[-1].ok:
            return unknown(check, "有时用得上，有时用不上，看不出为什么", **kw)
        return anomaly(check, "minor", "第二次没用上缓存，第三次才用上，可能在几个账号之间换", **kw)
    if any(u["write"] for u in usages):
        return anomaly(check, "major", "每次都重新存一遍，一次也没用上，多半在几个账号之间换来换去", **kw)
    return anomaly(check, "minor", "要求了缓存，却完全没有缓存", **kw)


def charges(sent: list[tuple[dict, Reply]]) -> Finding:
    """Cache use nobody asked for, over every request of the run."""
    check, looked, wrong, notes = "cache_unmarked", 0, [], []
    extra = hour = 0
    for body, reply in sent:
        if not reply.ok or not reply.total_input:
            continue
        looked += 1
        usage = cache_usage(reply)
        if '"cache_control"' not in json.dumps(body) and (usage["write"] or usage["read"]):
            extra += 1
            wrong.append(reply.exchange)
        elif usage["write_1h"]:
            hour += usage["write_1h"]
            wrong.append(reply.exchange)
    if not looked:
        return unknown(check, "返回里没有写用量，没法核对")
    if extra:
        notes.append(f"有 {extra} 次没要求缓存，也算了缓存")
    if hour:
        notes.append(f"有 {hour} 个 token 被换成了更贵的 1 小时缓存")
    kw = dict(basis="documented", evidence=wrong[:8], observed={"requests": looked, "unasked": extra, "write_1h": hour},
              expected={"unasked": 0, "write_1h": 0})
    return anomaly(check, "major", "；".join(notes), **kw) if notes else passed(check, f"看了 {looked} 次请求，没有乱算", **kw)
