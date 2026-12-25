"""Signature: is the thinking block real, was it made in this conversation, and
which model made it.

The relay produces one signed thinking block. It is then sent back to the relay
in altered conversations: with a damaged signature, with an edited history, and
to a model that is documented as unable to read it. Whoever really forwards the
block passes on what the API says about it.

Decisions read the status and the structured `input_transformations` list.
Error text is evidence for a human; the API does not promise its wording, so
no verdict depends on it.
"""

import copy
from collections.abc import Iterator

from ..models import ENFORCES_HISTORY, RECORDS_HISTORY, profile_for
from ..session import Reply
from ..verdict import Finding, Verdict, anomaly, passed, skipped, unknown
from . import Context

BINDING_BETA = "thinking-binding-controls-2026-08-01"
NEXT_QUESTION = "Thanks. Is that an even or an odd number?"
CHECKS = ("signature_tamper", "signature_binding", "model_binding", "thinking_roundtrip")
PREFIX, MODEL, ACCOUNT = ("prefix_binding_mismatch", "model_binding_mismatch",
                          "organization_binding_mismatch")
REFUSED = (400, 403, 404, 422, 503)


def run(ctx: Context) -> Iterator[Finding]:
    capture = _produce(ctx)
    if isinstance(capture, tuple):
        why, evidence = capture
        yield from (unknown(check, why, evidence=evidence) for check in CHECKS)
    else:
        yield from _replay_all(ctx, capture)


def _produce(ctx: Context) -> dict | tuple[str, list[str]]:
    """A signed thinking block from the relay, or (why there is none, evidence)."""
    question = ctx.bank.ask("math", ctx.rng, base=ctx.rng.randrange(50, 400),
                            exponent=ctx.rng.randrange(80, 160), modulus=ctx.rng.randrange(900, 1000))
    body = ctx.body(question, max_tokens=12000, effort="high", thinking=ctx.profile.thinking,
                    system=f"You help students check their homework. Worksheet {ctx.token()}.")
    reply = ctx.target.messages(body, "思考签名 · 取样")
    if not reply.ok:
        return f"请求未成功（{reply.why()}）", [reply.exchange]
    if not reply.signed_thinking:
        return "响应中没有带签名的思考块", [reply.exchange]
    return {"body": body, "blocks": reply.blocks, "exchange": reply.exchange}


def replay_body(capture: dict, *, model: str | None = None, damage: str | None = None,
                binding: bool = True) -> dict:
    """The next turn of the captured conversation.

    damage: None, "signature" (corrupt it), "history" (edit the first user
    message) or "no_thinking" (a control without the block).
    """
    source = capture["body"]
    body = {"model": model or source["model"], "max_tokens": 1024, "stream": True,
            "messages": copy.deepcopy(source["messages"])}
    for key in ("system", "tools"):
        if key in source:
            body[key] = copy.deepcopy(source[key])
    # Budgeted thinking only exists on models without block binding, and its
    # budget must stay below max_tokens.
    if source["thinking"]["type"] == "adaptive":
        body["thinking"] = dict(source["thinking"])
        if binding:
            body["thinking"]["block_binding"] = {"prefix_mismatch_behavior": "drop_block"}
    else:
        body["thinking"], body["max_tokens"] = dict(source["thinking"]), 4096
    if "output_config" in source:
        body["output_config"] = {"effort": "low"}
    blocks = copy.deepcopy(capture["blocks"])
    if damage == "no_thinking":
        blocks = [b for b in blocks if b.get("type") not in ("thinking", "redacted_thinking")] \
            or [{"type": "text", "text": "Done."}]
    if damage == "signature":
        block = next(b for b in blocks if b.get("type") == "thinking" and b.get("signature"))
        block["signature"] = corrupt(block["signature"])
    if damage == "history":
        body["messages"][0]["content"] += " Thank you!"
    body["messages"] += [{"role": "assistant", "content": blocks},
                         {"role": "user", "content": NEXT_QUESTION}]
    return body


def corrupt(signature: str) -> str:
    """Flip characters in the middle; length and alphabet stay valid."""
    middle = len(signature) // 2
    width = min(8, max(1, len(signature) // 4))
    segment = signature[middle:middle + width]
    return signature[:middle] + "".join("B" if c == "A" else "A" for c in segment) \
        + signature[middle + width:]


def reasons_of(reply: Reply) -> set[str]:
    return {str(t.get("reason")) for t in reply.transformations or []}


def _replay_all(ctx: Context, capture: dict) -> Iterator[Finding]:
    send, evidence = ctx.target.messages, [capture["exchange"]]
    binding = capture["body"]["thinking"]["type"] == "adaptive"
    beta = BINDING_BETA if binding else None
    intact = send(replay_body(capture), "思考签名 · 原样回传", beta=beta, fine=(400, 403, 422))
    evidence.append(intact.exchange)
    if binding and not intact.ok and intact.status in (400, 403, 422):
        # The relay may simply not accept the beta controls.
        binding, beta = False, None
        intact = send(replay_body(capture, binding=False), "思考签名 · 原样回传（不带 beta 参数）")
        evidence.append(intact.exchange)
    if not intact.ok:
        why, left = f"回传请求未成功（{intact.why()}）", CHECKS
        if intact.status == 400:
            control = send(replay_body(capture, damage="no_thinking", binding=False), "思考签名 · 不带思考块的对照")
            evidence.append(control.exchange)
            if control.ok:
                yield anomaly("thinking_roundtrip", "major", "回传中转自己返回的思考块，得到 400；去掉思考块则正常",
                              evidence=evidence)
                why, left = "未经改动的签名也被拒绝，无法判定", CHECKS[:-1]
        yield from (unknown(check, why, evidence=evidence) for check in left)
        return

    damaged = send(replay_body(capture, damage="signature", binding=binding), "思考签名 · 篡改签名", beta=beta, fine=(400,))
    proof = [*evidence, damaged.exchange]
    tamper = _tamper(damaged, proof)
    yield tamper
    if damaged.ok:  # nobody looked at the block, so nothing else about it can be told
        why = "篡改的签名未被拒绝，思考块可能未送达上游"
        yield from (unknown(check, why, evidence=proof) for check in CHECKS[1:])
        return
    yield _roundtrip(ctx, intact, evidence)
    checked = tamper.verdict is Verdict.PASS and not reasons_of(intact)
    yield _binding(ctx, capture, binding, intact, evidence)
    yield _witness(ctx, capture, binding and checked, evidence)


def _tamper(damaged: Reply, evidence: list[str]) -> Finding:
    check, kw = "signature_tamper", dict(basis="documented", evidence=evidence, observed={"status": damaged.status},
                                         expected={"status": 400})
    if damaged.ok:
        return anomaly(check, "major", "改动签名 8 位后仍返回 200", **kw)
    if damaged.status != 400:
        return unknown(check, f"响应不明确（{damaged.why()}）", **kw)
    return passed(check, "改动 8 位后返回 400", **kw)


def _binding(ctx: Context, capture: dict, binding: bool, intact: Reply, evidence: list[str]) -> Finding:
    """A block made for this very conversation stops working in another."""
    check, model = "signature_binding", ctx.cfg.model
    if model not in RECORDS_HISTORY:
        return skipped(check, "该型号的签名不记录会话内容")
    if reasons_of(intact):
        return unknown(check, "思考块在原会话中已失效，无法判定", evidence=evidence)
    edited = ctx.target.messages(replay_body(capture, damage="history", binding=binding), "思考签名 · 改动前文",
                                 beta=BINDING_BETA if binding else None, fine=(400,))
    reasons = reasons_of(edited)
    kw = dict(basis="documented", evidence=[*evidence, edited.exchange], expected={"dropped": [PREFIX]},
              observed={"status": edited.status, "dropped": sorted(reasons)})
    if PREFIX in reasons:
        return passed(check, f"改动前文后报 {PREFIX}", **kw)
    if edited.status == 400:
        return passed(check, "改动前文后返回 400", **kw)
    if not edited.ok:
        return unknown(check, f"响应不明确（{edited.why()}）", **kw)
    if ACCOUNT in reasons:
        return unknown(check, "各次请求由不同账号处理，无法判定", **kw)
    if not reasons and (edited.transformations is not None or (not binding and model in ENFORCES_HISTORY)):
        return anomaly(check, "major", "改动前文后，思考块仍被接受", **kw)
    return unknown(check, "响应未说明思考块是否仍有效", **kw)


def _witness(ctx: Context, capture: dict, usable: bool, evidence: list[str]) -> Finding:
    """A model that cannot read the claimed model's blocks, but can read those
    of cheaper and older ones, has to drop this block."""
    check, profile = "model_binding", ctx.profile
    if not profile.witness:
        return skipped(check, "官方文档未给出可用于核验该型号的读取规则")
    if not usable:
        return unknown(check, "中转不支持签名诊断参数，或思考块已失效", evidence=evidence)
    other = profile_for(profile.witness)
    reply = ctx.target.messages(replay_body(capture, model=other.id), f"思考签名 · 交由 {other.name} 读取",
                                beta=BINDING_BETA, once=True, fine=REFUSED)
    found = reasons_of(reply)
    kw = dict(basis="documented", evidence=[*evidence, reply.exchange], expected={"dropped": [MODEL]},
              observed={"reader": other.id, "status": reply.status, "dropped": sorted(found)})
    if not reply.ok:
        return unknown(check, f"{other.name} 不可用（{reply.why()}）", **kw)
    if MODEL in found:
        return passed(check, f"{other.name} 报 {MODEL}", **kw)
    if found or reply.transformations is None:
        return unknown(check, f"{other.name} 未给出型号核验结果", **kw)
    # The reader itself may have been swapped, so alone this is a warning.
    return anomaly(check, "minor", f"{other.name} 仍能读取该思考块，签名疑似由其他型号生成", **kw)


def _roundtrip(ctx: Context, intact: Reply, evidence: list[str]) -> Finding:
    """Called once the damaged block was refused, so blocks do reach the API."""
    check = "thinking_roundtrip"
    if ctx.profile.thinking["type"] != "adaptive":  # these models refuse a bad block and drop nothing quietly
        return passed(check, "思考块已送达并通过校验", basis="documented", evidence=evidence)
    if intact.transformations is None:
        return unknown(check, "请求成功，但响应未返回 input_transformations", evidence=evidence)
    reasons = reasons_of(intact)
    kw = dict(basis="documented", evidence=evidence, observed={"dropped": sorted(reasons)}, expected={"dropped": []})
    for reason, cause in ((ACCOUNT, "第二轮由其他账号处理"), (PREFIX, "前文被改写，或签名并非本次生成"),
                          (MODEL, "第二轮由其他型号处理")):
        if reason in reasons:
            return anomaly(check, "major", f"{reason}：{cause}", **kw)
    if reasons:
        return unknown(check, f"思考块被丢弃，原因不明（{'、'.join(sorted(reasons))[:100]}）", **kw)
    return passed(check, "思考块有效，未被丢弃", **kw)


# Read from the whole run ------------------------------------------------------

def reused(findings: list[Finding], replies: list[Reply]) -> list[Finding]:
    """No two replies of a run may carry the same signature. This costs no request."""
    owners: dict[str, list[str]] = {}
    for reply in replies:
        for mark in {b["signature"] for b in reply.blocks if b.get("type") == "thinking" and b.get("signature")}:
            owners.setdefault(mark, []).append(reply.exchange)
    twice = [ids for ids in owners.values() if len(ids) > 1]
    if not twice:
        return findings
    verdict = anomaly("signature_binding", "critical", f"{max(map(len, twice))} 个响应的签名完全相同",
                      basis="documented", evidence=max(twice, key=len), expected={"repeated": 0},
                      observed={"signatures": sum(map(len, owners.values())), "different": len(owners)})
    return [verdict if f.check == "signature_binding" else f for f in findings]


def weigh(findings: list[Finding]) -> list[Finding]:
    """Corroborate weak signals with independent evidence. A block another
    model could read is a warning by itself; with a second, independent sign
    of another model it is the worst finding there is."""
    by_check = {f.check: f for f in findings}
    hidden = by_check.get("hidden_content")
    extras = by_check.get("reply_extras")
    if extras is not None and extras.verdict is Verdict.ANOMALY and hidden is not None \
            and hidden.verdict is Verdict.ANOMALY and hidden.severity == "major":
        extras.severity = "major"
        extras.detail += "；隐藏提示词计量同时异常，推广内容与请求改写可能相关"
    identity = by_check.get("self_report")
    if identity is not None and identity.verdict is Verdict.ANOMALY:
        independent = [name for check, name in (("model_echo", "响应型号"), ("model_binding", "签名核验"),
                                                ("param_rule", "型号约束"))
                       if (f := by_check.get(check)) is not None and f.verdict is Verdict.ANOMALY
                       and f.severity in ("critical", "major")]
        if independent:
            identity.severity = "major"
            identity.detail += f"；{'、'.join(independent)}也存在独立异常"
    witness = by_check.get("model_binding")
    if witness is None or witness.verdict is not Verdict.ANOMALY:
        return findings
    signs = [name for check, name in (("signature_binding", "签名与会话绑定"), ("param_rule", "型号专属约束"))
             if check in by_check and by_check[check].severity]
    total = by_check.get("input_tokens")
    if total and total.severity and total.observed["deviation_percent"] < 0:
        signs.append("输入计量")
    if signs:
        witness.severity = "critical"
        witness.detail += f"；{'、'.join(signs)}同样不符"
    return findings
