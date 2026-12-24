"""Signature: is the thinking block real, whose is it, and did its context
survive the trip.

The relay produces one signed thinking block. It is then replayed

- to the official API, which can verify it (needs an official key), and
- to the relay itself, which must refuse a damaged one (needs no key).

Decisions compare a replay with its controls and read the structured
`input_transformations` list. Error text is evidence for a human; the API
does not promise its wording, so no verdict depends on it.
"""

import copy
from collections.abc import Iterator

from ..models import ENFORCES_HISTORY, RECORDS_HISTORY, profile_for
from ..session import Reply, Session
from ..verdict import Finding, Verdict, anomaly, passed, skipped, unknown
from . import Context

BINDING_BETA = "thinking-binding-controls-2026-08-01"
NEXT_QUESTION = "Thanks. Is that an even or an odd number?"
OFFICIAL_CHECKS = ("signature_genuine", "context_binding", "model_witness")
RELAY_CHECKS = ("signature_fresh", "thinking_roundtrip")
PREFIX, MODEL, ACCOUNT = ("prefix_binding_mismatch", "model_binding_mismatch",
                          "organization_binding_mismatch")
NEEDS_KEY = "需要官方 Key 才能核对"
# Two documented causes fit an account mismatch on a model whose blocks are
# not account-bound: another model made the block, or the account that made
# it lost its standing. The reason does not tell them apart, so no verdict.
ACCOUNT_CLUE = "官方说这个签名属于别的账号，没有往下核对。可能是别的型号写的，也可能是中转的账号被官方限制了"


def run(ctx: Context) -> Iterator[Finding]:
    capture = produce(ctx, reasoning_body(ctx), "做一道数学题，拿到签名")
    if isinstance(capture, tuple):
        why, evidence = capture
        for check in RELAY_CHECKS + (OFFICIAL_CHECKS if ctx.official else ()):
            yield unknown(check, why, evidence=evidence)
    else:
        yield from _relay_side(ctx, capture)
        if ctx.official:
            yield from _official_side(ctx, capture)
    if not ctx.official:
        for check in OFFICIAL_CHECKS:
            yield skipped(check, NEEDS_KEY)


def reasoning_body(ctx: Context) -> dict:
    question = ctx.bank.ask("math", ctx.rng, base=ctx.rng.randrange(50, 400),
                            exponent=ctx.rng.randrange(80, 160), modulus=ctx.rng.randrange(900, 1000))
    return ctx.body(question, max_tokens=12000, effort="high", thinking=ctx.profile.thinking,
                    system=f"You help students check their homework. Worksheet {ctx.token()}.")


def produce(ctx: Context, body: dict, purpose: str) -> dict | tuple[str, list[str]]:
    """A signed thinking block from the relay, or (why there is none, evidence)."""
    reply = ctx.target.messages(body, purpose)
    if not reply.ok:
        return f"请求没有成功（{reply.why()}）", [reply.exchange]
    if not reply.signed_thinking:
        return "回答里没有签名。可能模型这次没有思考，也可能被中转删掉了", [reply.exchange]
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


def _relay_side(ctx: Context, capture: dict) -> list[Finding]:
    """What the relay does with a good block and with a damaged one."""
    send = ctx.target.messages
    evidence = [capture["exchange"]]
    binding = capture["body"]["thinking"]["type"] == "adaptive"
    beta = BINDING_BETA if binding else None
    intact = send(replay_body(capture), "接着聊，带上刚才的思考", beta=beta)
    evidence.append(intact.exchange)
    if binding and not intact.ok and intact.status in (400, 403, 422):
        # The relay may simply not accept the beta controls.
        binding, beta = False, None
        intact = send(replay_body(capture, binding=False), "接着聊，带上刚才的思考（换一种发法）")
        evidence.append(intact.exchange)
    if not intact.ok:
        if intact.status != 400:
            why = f"接着聊的请求没有成功（{intact.why()}）"
            return [unknown(c, why, evidence=evidence) for c in RELAY_CHECKS]
        control = send(replay_body(capture, damage="no_thinking", binding=False), "接着聊，不带思考")
        evidence.append(control.exchange)
        if not control.ok:
            why = f"接着聊这件事本身就不被接受（{control.why()}）"
            return [unknown(c, why, evidence=evidence) for c in RELAY_CHECKS]
        return [unknown("signature_fresh", "没改过的签名也被拒绝，看不出来", evidence=evidence),
                anomaly("thinking_roundtrip", "major", "它自己给的思考，带回去却被拒绝，聊到第二轮就会断",
                        evidence=evidence)]

    roundtrip = _roundtrip(intact, evidence)
    damaged = send(replay_body(capture, damage="signature", binding=binding), "接着聊，但把签名改坏", beta=beta)
    if damaged.ok and roundtrip.verdict is Verdict.PASS:
        # A relay that drops the blocks gets no complaint about them either.
        roundtrip = unknown("thinking_roundtrip", "接得上，但中转可能根本没把思考转过去", evidence=evidence)
    return [_fresh(ctx, capture, binding, intact, damaged), roundtrip]


def _fresh(ctx: Context, capture: dict, binding: bool, intact: Reply, damaged: Reply) -> Finding:
    """A real signature fails once it is damaged, and one made for this very
    conversation stops working in another."""
    check, model = "signature_fresh", ctx.cfg.model
    evidence = [capture["exchange"], intact.exchange, damaged.exchange]
    kw = dict(basis="documented", evidence=evidence)
    if PREFIX in reasons_of(intact):
        return anomaly(check, "major", "签名和这次对话对不上，是从别处拿来的，或者对话被改过",
                       observed={"dropped": sorted(reasons_of(intact))}, **kw)
    if damaged.ok:
        return anomaly(check, "major", "签名改坏了它也照收，说明没人检查，或者思考在半路被删了",
                       observed={"damaged": damaged.status}, expected={"damaged": 400}, **kw)
    if damaged.status != 400:
        return unknown(check, f"没有得到明确的答复（{damaged.why()}）", **kw)
    if model not in RECORDS_HISTORY:
        return passed(check, "改坏的签名会被拒绝", observed={"damaged": 400}, **kw)
    edited = ctx.target.messages(replay_body(capture, damage="history", binding=binding), "换一段对话，再带上刚才的思考",
                                 beta=BINDING_BETA if binding else None)
    evidence.append(edited.exchange)
    reasons = reasons_of(edited)
    kw["observed"] = {"damaged": 400, "other_conversation": edited.status, "dropped": sorted(reasons)}
    if edited.status == 400 or PREFIX in reasons:
        return passed(check, "改坏或挪到别的对话都会失效，是现做的", **kw)
    if not edited.ok:
        return unknown(check, f"没有得到明确的答复（{edited.why()}）", **kw)
    if ACCOUNT in reasons:
        return unknown(check, "几次请求走了不同的账号，看不出来", **kw)
    if not reasons and (edited.transformations is not None or (not binding and model in ENFORCES_HISTORY)):
        return anomaly(check, "major", "换了对话，签名照样能用，不是为这次对话做的", **kw)
    return unknown(check, "换了对话仍有回答，但没说签名还算不算数，看不出来", **kw)


def reused(findings: list[Finding], replies: list[Reply]) -> list[Finding]:
    """No two replies of a run may carry the same signature. This costs no request."""
    owners: dict[str, list[str]] = {}
    for reply in replies:
        for mark in {b["signature"] for b in reply.blocks if b.get("type") == "thinking" and b.get("signature")}:
            owners.setdefault(mark, []).append(reply.exchange)
    twice = [ids for ids in owners.values() if len(ids) > 1]
    if not twice:
        return findings
    verdict = anomaly("signature_fresh", "critical", f"{max(map(len, twice))} 次不同的请求，给的是同一个签名",
                      basis="documented", evidence=max(twice, key=len),
                      observed={"replies": sum(map(len, owners.values())), "different": len(owners)})
    return [verdict if f.check == "signature_fresh" else f for f in findings]


def _roundtrip(intact: Reply, evidence: list[str]) -> Finding:
    if intact.transformations is None:
        return unknown("thinking_roundtrip", "接得上，但它没说上一轮的思考还在不在",
                       evidence=evidence)
    reasons = reasons_of(intact)
    kw = dict(basis="documented", evidence=evidence, observed={"dropped": sorted(reasons)})
    if ACCOUNT in reasons:
        return anomaly("thinking_roundtrip", "major",
                       "第二轮换了账号，上一轮的思考丢了", **kw)
    if PREFIX in reasons:
        return anomaly("thinking_roundtrip", "major",
                       "前面的对话被改过，上一轮的思考丢了", **kw)
    if MODEL in reasons:
        return anomaly("thinking_roundtrip", "major", "第二轮换了模型，上一轮的思考丢了", **kw)
    if reasons:
        return unknown("thinking_roundtrip", f"上一轮的思考丢了，原因不明（{'、'.join(sorted(reasons))}）", **kw)
    return passed("thinking_roundtrip", "上一轮的思考还在", **kw)


def _official_side(ctx: Context, capture: dict) -> list[Finding]:
    official: Session = ctx.official
    beta = BINDING_BETA if capture["body"]["thinking"]["type"] == "adaptive" else None

    def replay(purpose: str, **kw) -> Reply:
        return official.messages(replay_body(capture, **kw), purpose, beta=beta)

    intact = replay("官方核对：没改过的签名")
    evidence = [capture["exchange"], intact.exchange]
    if intact.status == 400:
        control = replay("官方对照：不带思考", damage="no_thinking")
        evidence.append(control.exchange)
        if not control.ok:
            why = f"官方不接受这段对话本身（{control.why()}）"
            return [unknown(c, why, evidence=evidence) for c in OFFICIAL_CHECKS]
        broken = "官方不认这个签名，没法往下看"
        return [anomaly("signature_genuine", "critical",
                        "官方说签名是假的，或者被改过",
                        basis="official_live", evidence=evidence),
                unknown("context_binding", broken, evidence=evidence),
                unknown("model_witness", broken, evidence=evidence)]
    if not intact.ok:
        why = f"官方接口没有正常回应（{intact.why()}）"
        return [unknown(c, why, evidence=evidence) for c in OFFICIAL_CHECKS]

    damaged = replay("官方对照：改坏签名", damage="signature")
    evidence.append(damaged.exchange)
    if damaged.status == 400:
        genuine = passed("signature_genuine", "官方认，是真的",
                         basis="official_live", evidence=evidence)
    else:
        genuine = unknown("signature_genuine", "改坏的签名官方也没拒绝，这次不算数", evidence=evidence)
    if genuine.verdict.value != "pass":
        return [genuine] + [unknown(c, "签名没核对成，没法往下看", evidence=evidence)
                            for c in OFFICIAL_CHECKS[1:]]
    return [genuine, _context(replay, intact, evidence[:2]), _witness(ctx, replay, intact, capture)]


def _context(replay, intact: Reply, evidence: list[str]) -> Finding:
    reasons = reasons_of(intact)
    kw = dict(basis="official_live", observed={"dropped": sorted(reasons)})
    if PREFIX in reasons:
        return anomaly("context_binding", "critical",
                       "官方看到的对话，和我们发出的不一样",
                       evidence=evidence, **kw)
    if ACCOUNT in reasons:
        return unknown("context_binding", "这个型号只有原来的账号能核对，我们核对不了",
                       evidence=evidence, **kw)
    if intact.transformations is None or reasons:
        return unknown("context_binding", "官方没有给出能用的结果", evidence=evidence, **kw)
    edited = replay("官方对照：改一下前面的对话", damage="history")
    evidence = evidence + [edited.exchange]
    if PREFIX not in reasons_of(edited):
        return unknown("context_binding", "这个型号的签名不记录对话，没法核对", evidence=evidence, **kw)
    return passed("context_binding", "官方看到的对话，和我们发出的一样",
                  evidence=evidence, **kw)


def _witness(ctx: Context, replay, intact: Reply, capture: dict) -> Finding:
    profile, reasons = ctx.profile, reasons_of(intact)
    evidence = [capture["exchange"], intact.exchange]
    kw = dict(basis="official_live")
    if MODEL in reasons:
        return anomaly("model_witness", "critical",
                       f"官方说它不是 {profile.name} 写的",
                       evidence=evidence, observed={"dropped": sorted(reasons)}, **kw)
    if ACCOUNT in reasons and not profile.account_bound and profile.listed:
        return unknown("model_witness", ACCOUNT_CLUE, evidence=evidence,
                       observed={"dropped": sorted(reasons)}, **kw)
    if not profile.witness:
        return skipped("model_witness", "官方没有公布怎么分辨这个型号")
    other = profile_for(profile.witness)
    reply = replay(f"官方对照：换 {other.name} 来读", model=other.id)
    evidence.append(reply.exchange)
    found = reasons_of(reply)
    observed = {"witness": other.id, "dropped": sorted(found)}
    if not reply.ok or reply.transformations is None:
        return unknown("model_witness", f"官方没有给出结果（{reply.why()}）" if not reply.ok
                       else "官方没有说清楚", evidence=evidence, observed=observed)
    if MODEL in found:
        return passed("model_witness", f"官方的核对结果和 {profile.name} 相符",
                      evidence=evidence, observed=observed, **kw)
    if ACCOUNT in found and not profile.account_bound:
        return unknown("model_witness", ACCOUNT_CLUE, evidence=evidence,
                       observed=observed, **kw)
    if not found:
        return anomaly("model_witness", "critical",
                       f"不是 {profile.name} 写的，实际是更便宜或更旧的型号", evidence=evidence, observed=observed, **kw)
    return unknown("model_witness", "官方给的原因说明不了问题", evidence=evidence, observed=observed)

