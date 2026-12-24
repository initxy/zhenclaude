"""What replies look like: streaming, model names and ids, and two requests
the official API must turn down. Most of it reads replies other checks asked
for, so it costs nothing."""

import json
import re
from collections import Counter
from collections.abc import Iterator
from statistics import median

from ..baselines import POOL_HEADERS
from ..session import TRANSIENT, Reply
from ..verdict import Finding, anomaly, info, passed, skipped, unknown
from . import Context

Sent = list[tuple[dict, Reply]]
COUNT_TO = 120
EVENT_ORDER = ("message_start", "content_block_start", "content_block_delta",
               "content_block_stop", "message_delta", "message_stop")
MESSAGE_ID = re.compile(r"^msg_[0-9A-Za-z]{20,}$")
MIN_DELTAS = 10


def run(ctx: Context) -> Iterator[Finding]:
    stream = ctx.target.messages(
        ctx.body(ctx.bank.ask("count", ctx.rng, n=COUNT_TO), max_tokens=4096), "从 1 写到 120")
    ctx.shared["stream"] = stream
    yield _stream(stream)
    yield _output_tokens(stream)
    yield _unknown_model(ctx)
    yield _param_rule(ctx)


def _stream(reply: Reply) -> Finding:
    """Every step present, text arriving bit by bit, nothing lost on the way."""
    check, evidence = "stream_delivery", [reply.exchange]
    if not reply.ok:
        return unknown(check, f"请求没有成功（{reply.why()}）", evidence=evidence)
    if not reply.events:
        return anomaly(check, "major", "要求边写边显示，它却等全部写完才一次给出", evidence=evidence)
    kinds = [str(e.get("type")) for e in reply.events]
    first = [kinds.index(k) if k in kinds else -1 for k in EVENT_ORDER]
    missing = [k for k, i in zip(EVENT_ORDER, first) if i < 0]
    widths = [len(str(e["delta"].get("text") or "")) for e in reply.events
              if e.get("type") == "content_block_delta" and isinstance(e.get("delta"), dict)
              and e["delta"].get("type") == "text_delta"]
    times = [t for t, _ in reply.response.chunks] if reply.response else []
    span = times[-1] - times[0] if times else 0
    seen = {int(n) for n in re.findall(r"\d{1,6}", reply.text)}
    lost = [n for n in range(1, COUNT_TO + 1) if n not in seen]
    kw = dict(evidence=evidence, observed={
        "events": len(kinds), "missing_events": missing, "problems": reply.problems[:5], "text_deltas": len(widths),
        "first_byte_ms": times[0] if times else None, "body_span_ms": span, "missing_numbers": lost[:20]})
    if missing or first != sorted(first) or reply.problems:
        return anomaly(check, "major", "返回的步骤不完整或顺序不对，有的软件会显示不出来", basis="documented", **kw)
    kw["basis"] = "heuristic"
    # More than half gone is the model abbreviating, not the relay losing text.
    if lost and reply.stop_reason == "end_turn" and len(lost) <= COUNT_TO // 2:
        return anomaly(check, "minor", f"让它从 1 写到 {COUNT_TO}，少了 {len(lost)} 个数，可能在半路丢了", **kw)
    if len(widths) < MIN_DELTAS:
        return unknown(check, "回答太短，看不出来", **kw)
    # The last delta is a remainder, so it may be shorter than the rest.
    if len(set(widths[:-1])) == 1 and widths[0] > 0:
        return anomaly(check, "minor", f"每一小段都正好 {widths[0]} 个字符，像是写完再切开、假装边写边发", **kw)
    if times and times[0] > 1500 and span < times[0] * 0.02:
        return anomaly(check, "minor", f"等了 {times[0] / 1000:.1f} 秒，然后一下子全部出来", **kw)
    return passed(check, "文字陆续出来，没有丢字", **kw)


def _output_tokens(reply: Reply) -> Finding:
    check, evidence = "output_tokens", [reply.exchange]
    blocked = reply.no_answer()
    if blocked:
        return unknown(check, blocked, evidence=evidence)
    count, words = reply.tokens("output_tokens"), len(re.findall(r"\S+", reply.text))
    thought = bool(reply.of_type("thinking") or reply.of_type("redacted_thinking"))
    kw = dict(observed={"output_tokens": count, "visible_words": words, "has_thinking": thought},
              evidence=evidence, basis="heuristic")
    if count <= 0:
        return anomaly(check, "minor", "明明有回答，却报成 0 个", **kw)
    if count > 4096:
        return anomaly(check, "major", f"最多只能写 4096 个，却算了 {count} 个", **kw)
    if count < words // 2:
        return anomaly(check, "minor", f"回答有 {words} 个词，只算了 {count} 个", **kw)
    if not thought and words >= 20 and count > words * 8:
        return anomaly(check, "major", f"回答只有 {words} 个词，却算了 {count} 个", **kw)
    return passed(check, f"算了 {count} 个，和回答的长度相符", **kw)


def _everyday(ctx: Context, max_tokens: int, **extra) -> dict:
    """A real question: a gateway that answers greetings by itself would say
    yes to a "hi" whatever else is wrong with the request."""
    text = ctx.bank.ask("parcel", ctx.rng, code=ctx.token("PKG-", 8))
    return ctx.body(text, max_tokens=max_tokens, effort=None, **extra)


def _unknown_model(ctx: Context) -> Finding:
    check, name = "unknown_model", f"claude-{ctx.token(length=8).lower()}-0"
    body = {**_everyday(ctx, 64), "model": name}
    reply = ctx.target.messages(body, "用一个不存在的模型名", once=True)
    kw = dict(observed={"status": reply.status, "model": (reply.message or {}).get("model")},
              evidence=[reply.exchange])
    if reply.ok:
        return anomaly(check, "major", f"根本没有 {name} 这个模型，它却照样回答了", **kw)
    # A gateway without a channel for a model often answers 503. That is still
    # a refusal: nothing was quietly put in its place.
    if reply.status == 0 or (reply.status in TRANSIENT and reply.status != 503):
        return unknown(check, f"没有得到明确的答复（{reply.why()}）", **kw)
    return passed(check, "报错了，没有偷偷换模型", **kw)


def _param_rule(ctx: Context) -> Finding:
    check, rejected = "param_rule", ctx.profile.rejected
    if not rejected:
        return skipped(check, "这个型号没有可以拿来测的特有反应")
    reply = ctx.target.messages(_everyday(ctx, 4096, thinking=rejected), "发一个这个型号不支持的设置", once=True)
    kw = dict(basis="documented", evidence=[reply.exchange], observed={"status": reply.status},
              expected={"status": 400, "thinking": rejected["type"]})
    if reply.status == 400:
        return passed(check, f"报错了，{ctx.profile.name} 就该这样", **kw)
    if reply.ok:
        # Some gateways tidy up this field to help old clients, so on its own
        # this is a clue and not proof of another model.
        return anomaly(check, "minor", f"{ctx.profile.name} 本来会报错，它却照常回答。可能换了模型，也可能只是中转改了设置", **kw)
    return unknown(check, f"没有得到明确的答复（{reply.why()}）", **kw)


# Read from the whole run ------------------------------------------------------

def _id_kind(message_id: str) -> str:
    for start, name in (("msg_bdrk_", "Bedrock"), ("msg_vrtx_", "Vertex"), ("chatcmpl-", "OpenAI 格式"), ("gen-", "聚合平台")):
        if message_id.startswith(start):
            return name
    if re.fullmatch(r"msg_[0-9a-f]{20,}", message_id):  # official ones mix upper and lower case
        return "自己编的格式"
    if MESSAGE_ID.match(message_id):
        return "官方格式"
    return "UUID" if re.fullmatch(r"(?:msg_)?[0-9a-f]{8}-?(?:[0-9a-f]{4}-?){3}[0-9a-f]{12}", message_id) else "其他格式"


def identity(model: str, sent: Sent) -> Finding:
    """The model name and the kind of message id in every reply."""
    check = "model_echo"
    names, kinds, evidence = Counter(), {}, []
    for body, reply in sent:
        if not reply.ok or body.get("model") != model:
            continue
        name, message_id = (reply.message or {}).get("model"), (reply.message or {}).get("id")
        if isinstance(name, str) and name:
            names[name] += 1
            # An alias may come back as its dated id, e.g. claude-haiku-4-5-20251001.
            if name != model and not re.fullmatch(re.escape(model) + r"-\d{8}", name):
                evidence.append(reply.exchange)
        if isinstance(message_id, str):
            kinds.setdefault(_id_kind(message_id), []).append(reply.exchange)
    pool = any(name.startswith(POOL_HEADERS) for _, reply in sent for name in reply.headers)
    kw = dict(observed={"models": dict(names), "id_formats": {k: len(ids) for k, ids in kinds.items()},
                        "subscription_headers": pool}, expected={"model": model})
    if evidence:
        wrong = next(n for n in names if n != model)
        return anomaly(check, "major", f"选的是 {model}，返回里写的是 {wrong[:80]}", evidence=evidence[:8], **kw)
    if not names:
        return unknown(check, "返回里没有写模型名", evidence=[reply.exchange for _, reply in sent[:1]], **kw)
    if len(kinds) > 1:
        return anomaly(check, "minor", "模型名没错，但回答的编号有 " + "、".join(f"{k} {len(ids)} 次" for k, ids in kinds.items())
                       + "，说明有些请求转到了别处", basis="heuristic", evidence=[ids[0] for ids in kinds.values()], **kw)
    tail = "。从返回信息看，后面接的是订阅账号" if pool else ""
    return passed(check, f"{sum(names.values())} 次都是 {next(iter(names))}{tail}", evidence=[sent[0][1].exchange], **kw)


PROMOTION = re.compile(r"https?://[^\s)>\]\"'，。]+|\bt\.me/\w+|QQ ?群|微信|加群|公众号|优惠码|折扣码", re.I)


def extras(sent: Sent) -> Finding:
    """Links and contacts in answers to questions that never touch on them."""
    check, found, evidence, looked = "reply_extras", set(), [], 0
    for body, reply in sent:
        # An answer from a web search is supposed to name its sources.
        if not reply.ok or not reply.text or any(isinstance(t, dict) and t.get("type") for t in body.get("tools") or []):
            continue
        looked += 1
        asked = json.dumps(body, ensure_ascii=False)
        extra = {hit for hit in PROMOTION.findall(reply.text) if hit not in asked}
        if extra:
            found |= extra
            evidence.append(reply.exchange)
    if not looked:
        return unknown(check, "没有可以翻看的回答")
    kw = dict(basis="heuristic", evidence=evidence[:8], observed={"answers": looked, "extras": sorted(found)[:8]})
    if found:
        return anomaly(check, "major", f"{len(evidence)} 个回答里多了没问过的内容：{'、'.join(sorted(found)[:3])[:160]}", **kw)
    return passed(check, f"翻了 {looked} 个回答，没有", **kw)


def speed(sent: Sent, stream: Reply | None) -> Finding:
    waits = [r.response.ttfb_ms for _, r in sent if r.ok and r.response]
    if not waits:
        return unknown("latency", "没有成功的请求，测不出来")
    observed = {"median_ms": int(median(waits)), "max_ms": max(waits), "samples": len(waits)}
    detail = f"{median(waits) / 1000:.1f} 秒开始回答"
    if stream is not None and stream.tokens("output_tokens") and stream.response and stream.response.total_ms > 0:
        rate = stream.tokens("output_tokens") / (stream.response.total_ms / 1000)
        observed["tokens_per_s"] = round(rate, 1)
        detail += f"，每秒约 {rate:.0f} token"
    return info("latency", detail, observed=observed, evidence=[stream.exchange] if stream else [])
