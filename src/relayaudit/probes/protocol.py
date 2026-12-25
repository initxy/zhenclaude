"""What replies look like: streaming, model names, ids and errors, and three
requests the API must turn down. Most of it reads replies other checks asked
for, so it costs nothing."""

import json
import re
from collections import Counter
from collections.abc import Iterator
from statistics import median

from ..baselines import COUNT_TOKENS, POOL_HEADERS, RATED
from ..config import MODES
from ..failures import BY_TYPE
from ..session import TRANSIENT, Reply
from ..verdict import Finding, anomaly, info, passed, skipped, unknown
from . import Context

Sent = list[tuple[dict, Reply]]
COUNT_TO = 120
EVENT_ORDER = ("message_start", "content_block_start", "content_block_delta",
               "content_block_stop", "message_delta", "message_stop")
MESSAGE_ID = re.compile(r"^msg_[0-9A-Za-z]{20,}$")
AT_ONCE_MS = 200  # no model writes the numbers this fast
MIN_DELTAS = 10
NO_SUCH_EFFORT = "highest"


def run(ctx: Context) -> Iterator[Finding]:
    body = ctx.body(ctx.bank.ask("count", ctx.rng, n=COUNT_TO), max_tokens=4096)
    stream = ctx.target.messages(body, f"流式输出 · 数字 1–{COUNT_TO}")
    ctx.shared["stream"] = stream
    yield _events(stream)
    yield _stream_consistency(ctx, body, stream)
    yield _timing(stream)
    yield _output_tokens(ctx, stream)
    yield _unknown_model(ctx)
    yield _param_rule(ctx)
    if ctx.cfg.mode == MODES[-1]:
        yield _effort(ctx)


def _events(reply: Reply) -> Finding:
    """Every step present and in order, and nothing lost on the way."""
    check, evidence = "sse_events", [reply.exchange]
    if not reply.ok:
        return unknown(check, f"请求未成功（{reply.why()}）", evidence=evidence)
    if not reply.events:
        return anomaly(check, "major", "stream 为 true，却未返回 SSE", basis="documented", evidence=evidence)
    kinds = [str(e.get("type")) for e in reply.events]
    first = [kinds.index(k) if k in kinds else -1 for k in EVENT_ORDER]
    missing = [k for k, i in zip(EVENT_ORDER, first) if i < 0]
    seen = {int(n) for n in re.findall(r"\d{1,6}", reply.text)}
    lost = [n for n in range(1, COUNT_TO + 1) if n not in seen]
    kw = dict(evidence=evidence, basis="documented", expected={"events": list(EVENT_ORDER), "missing_numbers": []},
              observed={"events": len(kinds), "missing_events": missing, "problems": reply.problems[:5],
                        "missing_numbers": lost[:20]})
    if missing:
        if reply.response and reply.response.truncated:
            return unknown(check, f"连接在事件完整结束前中断，缺少 {'、'.join(missing)}；不能据此判定网关重写 SSE", **kw)
        return anomaly(check, "major", f"缺少事件 {'、'.join(missing)}", **kw)
    if first != sorted(first) or reply.problems:
        if reply.response and reply.response.truncated:
            return unknown(check, "连接提前中断，流式事件不完整；无法区分传输中断与协议改写", **kw)
        return anomaly(check, "major", f"事件顺序或结构有误（{(reply.problems or ['顺序'])[0][:80]}）", **kw)
    # More than half gone is the model abbreviating, not the relay losing text.
    if lost and reply.stop_reason == "end_turn" and len(lost) <= COUNT_TO // 2:
        return anomaly(check, "minor", f"事件完整，但 {COUNT_TO} 个数字缺少 {len(lost)} 个", **{**kw, "basis": "heuristic"})
    return passed(check, f"共 {len(kinds)} 个事件，数字{'完整' if not lost else '未全部输出'}", **kw)


def _stream_consistency(ctx: Context, body: dict, streamed: Reply) -> Finding:
    check = "stream_nonstream"
    if not streamed.ok or not streamed.total_input:
        return unknown(check, "流式请求没有可比较的输入用量", evidence=[streamed.exchange])
    plain = ctx.target.messages({**body, "stream": False}, "流式对照 · 非流式相同请求")
    kw = dict(evidence=[streamed.exchange, plain.exchange], basis="documented",
              expected={"model": body["model"], "total_input": streamed.total_input},
              observed={"stream_model": (streamed.message or {}).get("model"),
                        "plain_model": (plain.message or {}).get("model"),
                        "stream_input": streamed.total_input, "plain_input": plain.total_input})
    if not plain.ok:
        return unknown(check, f"非流式请求未成功（{plain.why()}）", **kw)
    if not plain.total_input:
        return unknown(check, "非流式响应缺少输入用量", **kw)
    if (plain.message or {}).get("model") != (streamed.message or {}).get("model") \
            or plain.total_input != streamed.total_input:
        return anomaly(check, "minor",
                       f"流式输入 {streamed.total_input:,}、非流式 {plain.total_input:,} token；"
                       f"型号分别为 {(streamed.message or {}).get('model')} 与 {(plain.message or {}).get('model')}", **kw)
    return passed(check, f"两种方式均为 {plain.total_input:,} 输入 token，型号一致", **kw)


def _timing(reply: Reply) -> Finding:
    check, evidence = "stream_timing", [reply.exchange]
    if not reply.ok:
        return unknown(check, f"请求未成功（{reply.why()}）", evidence=evidence)
    widths = [len(str(e["delta"].get("text") or "")) for e in reply.events
              if e.get("type") == "content_block_delta" and isinstance(e.get("delta"), dict)
              and e["delta"].get("type") == "text_delta"]
    times = [t for t, _ in reply.response.chunks] if reply.response else []
    span = times[-1] - times[0] if times else 0
    kw = dict(evidence=evidence, basis="heuristic", observed={
        "text_deltas": len(widths), "first_byte_ms": times[0] if times else None, "body_span_ms": span})
    if not reply.events:
        return unknown(check, "未返回 SSE，无法测量", **kw)
    if len(widths) < MIN_DELTAS:
        return unknown(check, f"仅 {len(widths)} 个文本增量，不足以判定", **kw)
    # The last delta is a remainder, so it may be shorter than the rest.
    if len(set(widths[:-1])) == 1 and widths[0] > 0:
        return anomaly(check, "minor", f"{len(widths)} 个增量长度均为 {widths[0]} 个字符，疑似完整生成后切分", **kw)
    if times and times[0] > 1500 and span < times[0] * 0.02:
        return anomaly(check, "minor", f"等待 {times[0] / 1000:.1f} 秒后，全部内容在 {span} 毫秒内到达", **kw)
    if span < AT_ONCE_MS:
        return unknown(check, f"全部内容在 {span} 毫秒内到达，无法判定是否实时", **kw)
    return passed(check, f"{len(widths)} 个文本增量，在 {span / 1000:.1f} 秒内陆续到达", **kw)


def _output_tokens(ctx: Context, reply: Reply) -> Finding:
    check, evidence = "output_tokens", [reply.exchange]
    blocked = reply.no_answer()
    if blocked:
        return unknown(check, blocked, evidence=evidence)
    count, words = reply.tokens("output_tokens"), len(re.findall(r"\S+", reply.text))
    thought = bool(reply.of_type("thinking") or reply.of_type("redacted_thinking"))
    exact = not thought and ctx.cfg.model in RATED and reply.text.split() == [str(n) for n in range(1, COUNT_TO + 1)]
    kw = dict(observed={"output_tokens": count, "words": words, "characters": len(reply.text), "has_thinking": thought},
              expected={"output_tokens": COUNT_TOKENS} if exact else {}, evidence=evidence,
              basis="measured" if exact else "heuristic")
    if count <= 0:
        return anomaly(check, "minor", "已输出内容，上报为 0", **kw)
    if count > 4096:
        return anomaly(check, "major", f"上报 {count:,}，超过 max_tokens 4,096", **kw)
    if exact:
        share = 100 * (count / COUNT_TOKENS - 1)
        detail = f"上报 {count}，基准 {COUNT_TOKENS}（{share:+.0f}%）"
        if abs(share) <= 10:
            return passed(check, detail, **kw)
        return anomaly(check, "major" if share > 0 else "minor", detail + ("，且未返回思考块" if share > 0 else ""), **kw)
    if count < words // 2:
        return anomaly(check, "minor", f"输出 {words} 个词，仅上报 {count}", **kw)
    # A token holds one character or more.
    if not thought and count > len(reply.text) + 20:
        return anomaly(check, "major", f"上报 {count}，而可见内容仅 {len(reply.text)} 个字符，且未返回思考块", **kw)
    return passed(check, f"上报 {count}，输出 {words} 个词" + ("（含思考）" if thought else ""), **kw)


def _everyday(ctx: Context, max_tokens: int, **extra) -> dict:
    """A real question: a gateway that answers greetings by itself would say
    yes to a "hi" whatever else is wrong with the request."""
    text = ctx.bank.ask("parcel", ctx.rng, code=ctx.token("PKG-", 8))
    return ctx.body(text, max_tokens=max_tokens, effort=None, **extra)


def _unknown_model(ctx: Context) -> Finding:
    check, name = "unknown_model", f"claude-{ctx.token(length=8).lower()}-0"
    body = {**_everyday(ctx, 64), "model": name}
    reply = ctx.target.messages(body, "未知型号", once=True, fine=(400, 403, 404, 422, 503))
    kw = dict(observed={"status": reply.status, "model": (reply.message or {}).get("model")},
              expected={"status": "4xx"}, evidence=[reply.exchange])
    if reply.ok:
        return anomaly(check, "major", f"请求不存在的 {name}，返回 200", **kw)
    # A gateway without a channel for a model often answers 503. That is still
    # a refusal: nothing was quietly put in its place.
    if reply.status == 0 or (reply.status in TRANSIENT and reply.status != 503):
        return unknown(check, f"响应不明确（{reply.why()}）", **kw)
    return passed(check, f"返回 {reply.failure.http}", **kw)


def _must_reject(ctx: Context, check: str, label: str, body: dict) -> Finding:
    """One request with a value the documentation says is a 400."""
    reply = ctx.target.messages(body, label, once=True, fine=(400,))
    kw = dict(basis="documented", evidence=[reply.exchange], observed={"status": reply.status}, expected={"status": 400})
    if reply.status == 400:
        return passed(check, f"{label} 返回 400", **kw)
    if reply.ok:
        # Some gateways tidy up fields to help old clients, so on its own this
        # is a warning and no proof of another model.
        return anomaly(check, "minor", f"{label} 返回 200，应为 400", **kw)
    return unknown(check, f"响应不明确（{reply.why()}）", **kw)


def _param_rule(ctx: Context) -> Finding:
    rejected = ctx.profile.rejected
    if not rejected:
        return skipped("param_rule", "该型号没有可用于检测的专属约束")
    return _must_reject(ctx, "param_rule", f"thinking.type={rejected['type']}", _everyday(ctx, 4096, thinking=rejected))


def _effort(ctx: Context) -> Finding:
    if not ctx.profile.effort:
        return skipped("effort", "该型号不支持 effort 参数")
    return _must_reject(ctx, "effort", f"effort={NO_SUCH_EFFORT}",
                        _everyday(ctx, 1024, output_config={"effort": NO_SUCH_EFFORT}))


# Read from the whole run ------------------------------------------------------

OFFICIAL_ID = "官方格式"


def _id_kind(message_id: str) -> str:
    for start, name in (("msg_bdrk_", "Bedrock"), ("msg_vrtx_", "Vertex"), ("chatcmpl-", "OpenAI 格式"), ("gen-", "聚合平台格式")):
        if message_id.startswith(start):
            return name
    if re.fullmatch(r"msg_[0-9a-f]{20,}", message_id):  # official ones mix upper and lower case
        return "自定义格式"
    if MESSAGE_ID.match(message_id):
        return OFFICIAL_ID
    return "UUID" if re.fullmatch(r"(?:msg_)?[0-9a-f]{8}-?(?:[0-9a-f]{4}-?){3}[0-9a-f]{12}", message_id) else "其他格式"


def model_name(model: str, sent: Sent) -> Finding:
    check, names, wrong, right = "model_echo", Counter(), [], []
    for body, reply in sent:
        name = (reply.message or {}).get("model")
        if not reply.ok or body.get("model") != model or not isinstance(name, str) or not name:
            continue
        names[name] += 1
        # An alias may come back as its dated id, e.g. claude-haiku-4-5-20251001.
        same = name == model or re.fullmatch(re.escape(model) + r"-\d{8}", name)
        (right if same else wrong).append((reply.exchange, name))
    kw = dict(observed={"models": dict(names)}, expected={"model": model}, evidence=[i for i, _ in wrong or right][:8])
    if wrong:
        return anomaly(check, "major", f"{sum(names.values())} 个响应中 {len(wrong)} 个为 {wrong[0][1][:80]}", **kw)
    if not names:
        return unknown(check, "响应未包含 model 字段", **kw)
    return passed(check, f"{len(right)} 个响应均为 {right[0][1]}", **kw)


def message_ids(sent: Sent) -> Finding:
    """One kind of source for the whole run, and a kind a real source uses."""
    check, kinds = "message_id", {}
    for _, reply in sent:
        message_id = (reply.message or {}).get("id")
        if reply.ok and isinstance(message_id, str):
            kinds.setdefault(_id_kind(message_id), []).append(reply.exchange)
    pool = any(name.startswith(POOL_HEADERS) for _, reply in sent for name in reply.headers)
    kw = dict(basis="heuristic", observed={"formats": {k: len(ids) for k, ids in kinds.items()}, "subscription_headers": pool},
              evidence=[ids[0] for ids in kinds.values()] if len(kinds) > 1 else [i for ids in kinds.values() for i in ids][:8])
    if not kinds:
        return unknown(check, "响应未包含 id 字段", **kw)
    detail = "、".join(f"{k} {len(ids)} 个" for k, ids in kinds.items())
    if len(kinds) > 1:
        return anomaly(check, "minor", f"格式混杂：{detail}", **kw)
    if next(iter(kinds)) not in (OFFICIAL_ID, "Bedrock", "Vertex"):
        return anomaly(check, "minor", detail, **kw)
    return passed(check, detail + ("；响应头显示上游为订阅账号" if pool else ""), **kw)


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
        return unknown(check, "没有可供检索的回答")
    kw = dict(basis="heuristic", evidence=evidence[:8], observed={"answers": looked, "extras": sorted(found)[:8]})
    if found:
        return anomaly(check, "minor", f"{looked} 个回答中 {len(evidence)} 个包含 {'、'.join(sorted(found)[:3])[:160]}；可能来自模型主动引用或中转附加内容", **kw)
    return passed(check, f"检索 {looked} 个回答，未发现", **kw)


def errors(sent: Sent) -> Finding:
    """The shape of every refusal. SDKs read these fields to pick an exception."""
    check, bad, own, looked = "error_format", [], set(), []
    for _, reply in sent:
        if not reply.failure or not 400 <= reply.failure.http < 500:
            continue
        looked.append(reply.exchange)
        error = (reply.message or {}).get("error")
        inner = error if isinstance(error, dict) else {}
        kind = inner.get("type")
        if (reply.message or {}).get("type") != "error" or not (isinstance(kind, str) and kind and isinstance(inner.get("message"), str)):
            bad.append(reply.exchange)
        elif kind not in BY_TYPE:
            own.add(kind[:60])
    kw = dict(basis="documented", evidence=(bad or looked)[:8], observed={"replies": len(looked), "malformed": len(bad),
                                                                          "own_types": sorted(own)[:5]})
    if not looked:
        return unknown(check, "本次没有 4xx 响应", **kw)
    if bad:
        return anomaly(check, "minor", f"{len(looked)} 个 4xx 响应中 {len(bad)} 个结构不符", **kw)
    return passed(check, f"{len(looked)} 个 4xx 响应结构完整" + (f"；error.type 含自定义值 {'、'.join(sorted(own)[:2])}" if own else ""), **kw)


def _percentile(values: list[int], fraction: float) -> int:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, round((len(ordered) - 1) * fraction)))]


def speed(sent: Sent, stream: Reply | None) -> list[Finding]:
    waits = [r.response.ttfb_ms for _, r in sent if r.ok and r.response]
    first = info("ttfb", f"中位数 {median(waits) / 1000:.1f} 秒，p95 {_percentile(waits, .95) / 1000:.1f} 秒，"
                         f"最长 {max(waits) / 1000:.1f} 秒",
                 observed={"median_ms": int(median(waits)), "p95_ms": _percentile(waits, .95),
                           "max_ms": max(waits), "samples": len(waits)}) \
        if waits else skipped("ttfb", "没有成功的请求")
    timed = stream.response if stream is not None and stream.ok and stream.events else None
    span = timed.total_ms - timed.ttfb_ms if timed else 0
    count = stream.tokens("output_tokens") if timed else 0
    # Text that arrives all at once says nothing about how fast it was written.
    if not count or span < AT_ONCE_MS:
        return [first, skipped("throughput", "没有可用于测速的流式响应")]
    rate = count / (span / 1000)
    times = [t for t, _ in timed.chunks]
    gaps = [b - a for a, b in zip(times, times[1:]) if b > a]
    tpot = span / count
    kw = dict(evidence=[stream.exchange], observed={"tokens_per_s": round(rate, 1), "output_tokens": count,
                                                    "span_ms": span, "tpot_ms": round(tpot, 1),
                                                    "chunk_gap_p95_ms": _percentile(gaps, .95) if gaps else None})
    return [first, info("throughput", f"{rate:.0f} token/秒（{count} token，{span / 1000:.1f} 秒，"
                                      f"平均每 token {tpot:.0f} 毫秒）", **kw)]
