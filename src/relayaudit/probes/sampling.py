"""Checks that ask the same kind of question more than once: a relay that
swaps the model only now and then, and one that turns the thinking down."""

from collections import Counter
from collections.abc import Iterator

from ..session import Reply, Session
from ..verdict import Finding, anomaly, passed, skipped, unknown
from . import Context
from .billing import NO_USAGE
from .signature import ACCOUNT, BINDING_BETA, MODEL, NEEDS_KEY, produce, reasoning_body, reasons_of, replay_body

SAMPLES = 5


def bound(clean: int) -> int:
    """Upper 95% limit, in percent, on a rate never seen in `clean` tries."""
    return round(100 * (1 - 0.05 ** (1 / clean)))


def run(ctx: Context) -> Iterator[Finding]:
    yield _signature_samples(ctx)
    yield _effort(ctx)


def _signature_samples(ctx: Context) -> Finding:
    check = "signature_samples"
    if not ctx.official:
        return skipped(check, NEEDS_KEY)
    tally, evidence = Counter(), []
    for number in range(1, SAMPLES + 1):
        kind, ids = _sample(ctx, number)
        tally[kind] += 1
        evidence += ids
    kw = dict(basis="official_live", observed=dict(tally), evidence=evidence, expected={"genuine": SAMPLES})
    bad, genuine = tally["other_model"] + tally["forged"], tally["genuine"]
    if bad:
        what = f"不是 {ctx.profile.name}" if not tally["forged"] else "官方不认"
        return anomaly(check, "critical", f"问了 {SAMPLES} 次，有 {bad} 次{what}", **kw)
    if genuine < SAMPLES // 2:
        return unknown(check, f"问了 {SAMPLES} 次，只有 {genuine} 次能判断，太少了", **kw)
    kw["observed"]["rate_below_percent"] = bound(genuine)
    return passed(check, f"问了 {genuine} 次，都是真的。偶尔才换一次的，还是可能漏掉", **kw)


def _sample(ctx: Context, number: int) -> tuple[str, list[str]]:
    """(what it turned out to be, evidence)."""
    body = reasoning_body(ctx)
    capture = produce(ctx, body, f"第 {number} 道题")
    if isinstance(capture, tuple):
        return "undecided", capture[1]
    evidence = [capture["exchange"]]
    beta = BINDING_BETA if body["thinking"]["type"] == "adaptive" else None
    reader = ctx.profile.witness or ctx.cfg.model

    def replay(purpose: str, **kw) -> Reply:
        reply = ctx.official.messages(replay_body(capture, model=reader, **kw), purpose, beta=beta)
        evidence.append(reply.exchange)
        return reply

    reply = replay(f"官方核对第 {number} 道题")
    if reply.status == 400:
        control = replay(f"官方对照第 {number} 道题：不带思考", damage="no_thinking")
        return ("forged" if control.ok else "undecided"), evidence
    found = reasons_of(reply)
    if not reply.ok or (beta and reply.transformations is None):
        return "undecided", evidence
    if not ctx.profile.witness:
        return ("other_model" if MODEL in found else "undecided" if found - {ACCOUNT} else "genuine"), evidence
    if MODEL in found:
        return "genuine", evidence
    return ("undecided" if found else "other_model"), evidence


def _effort(ctx: Context) -> Finding:
    check = "effort_levels"
    if not ctx.profile.effort:
        return skipped(check, "这个型号没有思考强度可调")
    question = ctx.bank.ask("math", ctx.rng, base=ctx.rng.randrange(50, 400),
                            exponent=ctx.rng.randrange(80, 160), modulus=ctx.rng.randrange(900, 1000))
    evidence: list[str] = []

    def both(session: Session, prefix: str) -> tuple[int, int] | None:
        used = []
        for effort, label in (("low", "少想"), ("high", "多想")):
            reply = session.messages(ctx.body(question, max_tokens=12000, effort=effort), f"{prefix}同一道题，让它{label}")
            evidence.append(reply.exchange)
            if not reply.ok:
                return None
            used.append(reply.tokens("output_tokens"))
        return used[0], used[1]

    mine = both(ctx.target, "")
    if mine is None:
        return unknown(check, "请求没有成功", evidence=evidence)
    kw = dict(observed={"low": mine[0], "high": mine[1]}, evidence=evidence)
    if not all(mine):
        return unknown(check, NO_USAGE, **kw)
    if mine[1] > mine[0] * 1.3:
        return passed(check, f"少想用 {mine[0]} 个 token，多想用 {mine[1]} 个，正常", **kw)
    normal = both(ctx.official, "官方对照：") if ctx.official else None
    if normal and normal[1] > normal[0] * 1.3:
        return anomaly(check, "minor", f"让它多想也只用了 {mine[1]} 个 token，官方会用 {normal[1]} 个",
                       expected={"low": normal[0], "high": normal[1]}, basis="official_live", **kw)
    return unknown(check, "多想和少想差别不大，题目简单时也会这样", **kw)
