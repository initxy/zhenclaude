"""Run orchestration: preflight, every probe family in random order, one
report. One request is in flight at a time, from start to end. A family that
fails degrades to unknown findings; it never takes the rest of the run down
with it."""

import random
import secrets
import time
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import __version__
from .baselines import MEASURED
from .budget import BudgetExceeded, Cancelled, RequestBudget
from .catalog import CHECKS, included
from .config import MODES, PACE_S, PLANNED_REQUESTS, Config
from .failures import KINDS, Failure, summarise
from .http import HTTPClient, proxy_for
from .judge import dimensions, finding_dict, headline
from .models import RULES_RECORDED, profile_for
from .probes import Context, billing, conversation, features, injection, protocol, signature, tools
from .prompts import PromptBank
from .redact import Redactor
from .session import Reply, Session
from .transcript import Transcript
from .verdict import Finding, Verdict, info, skipped, unknown

SCHEMA_VERSION = 2
# name: (what the progress line says, how, the mode it belongs to, the checks it owns)
FAMILIES = {
    "injection": ("隐藏提示词与身份", injection.run, "standard", ("hidden_content", "self_report")),
    "protocol": ("流式输出与参数约束", protocol.run, "standard",
                 ("sse_events", "stream_timing", "output_tokens", "unknown_model", "param_rule", "effort")),
    "signature": ("思考签名", signature.run, "standard", signature.CHECKS),
    "billing": ("用量与缓存", billing.run, "standard", ("max_tokens", "system_prompt", "fresh_reply", "cache_read")),
    "tools": ("工具调用", tools.run, "standard", ("tool_call",)),
    "conversation": ("多轮对话与长上下文", conversation.run, "deep", ("cache_multiturn", "history", "long_context")),
    "features": ("扩展能力", features.run, "deep", ("image_base64", "pdf_base64", "web_search")),
}
CUT_SHORT = "检测提前结束，未执行到此项"
NOT_IN_MODE = "仅深度检测包含此项"
CANNED = "响应为固定内容，无法判定"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _trouble(target: Session, cause: str | None) -> list[dict]:
    """Every kind of failure of this run, explained. What a check asked for on
    purpose is not among them."""
    noted = list(target.failures)
    if target.canned:
        noted += [(exchange, Failure("stock", 200, 200, target.stock_answer), False) for exchange in sorted(target.canned)]
    return summarise(noted, cause)


def run_audit(cfg: Config, *, on_progress=None, cancel=None, bank: PromptBank | None = None,
              seed: int | None = None, client=None, sleep=time.sleep) -> dict:
    """Audit one endpoint and return the report dict (see docs/report-v2.schema.json)."""
    bank = bank or PromptBank.builtin()
    seed = secrets.randbits(48) if seed is None else seed
    rng = random.Random(seed)
    profile = profile_for(cfg.model)
    budget = RequestBudget(cfg.max_requests, cfg.deadline, cancel=cancel)
    transcript = Transcript()
    started = _now()

    within = MODES[:MODES.index(cfg.mode) + 1]
    # A fixed order is itself a fingerprint a relay could match on. Injection
    # stays first because later families read its token surplus.
    rest = [name for name, (_, _, level, _) in FAMILIES.items() if level in within and name != "injection"]
    rng.shuffle(rest)
    plan = ["injection", *rest]
    state = {"step": "连通性", "note": None, "planned": PLANNED_REQUESTS[cfg.mode]}

    def report_progress():
        if on_progress:
            on_progress({**state, "requests": budget.sent})

    def sending(*_):
        state["note"] = None
        report_progress()

    def waiting(note: str):
        state["note"] = note
        report_progress()

    client = client or HTTPClient(cfg.base_url, proxy=proxy_for(urlsplit(cfg.base_url).hostname or ""), timeout=cfg.timeout,
                                  max_bytes=cfg.max_response_bytes, block_private=cfg.block_private)
    target = Session(client, cfg.key, budget, transcript, auth=cfg.auth, sleep=sleep, pace=PACE_S,
                     on_request=sending, on_wait=waiting)
    ctx = Context(cfg, profile, target, bank, rng)

    sent: list[tuple[dict, Reply]] = []
    send = target.messages

    def recorded(body: dict, purpose: str, **kw) -> Reply:
        reply = send(body, purpose, **kw)
        sent.append((body, reply))
        return reply

    target.messages = recorded

    findings: list[Finding] = []
    abort, cause = None, None
    try:
        report_progress()
        first = injection.opening(ctx)
        if not first.ok:
            cause = first.failure.kind
            abort = {"code": KINDS[cause].code, "detail": first.why()}
        else:
            for name in plan:
                state["step"] = FAMILIES[name][0]
                report_progress()
                findings += _run_family(name, ctx)
            findings = _whole_run(ctx, findings, sent, budget)
            cause = budget.cause if budget.halted else None
        state["step"] = "生成报告"
        report_progress()
    except Cancelled:
        abort = {"code": "cancelled", "detail": "检测已取消"}

    seen = {f.check for f in findings}
    for check in CHECKS.values():
        if check.id not in seen:
            findings.append(skipped(check.id, "未执行到此项" if included(check.id, cfg.mode) else NOT_IN_MODE))
    order = list(CHECKS)
    findings = sorted(findings, key=lambda f: order.index(f.check))

    trouble = _trouble(target, cause)
    # A failure on the very last request ends the run too.
    stopped = budget.stopped or (budget.halted if cause else None)
    if abort and abort["code"] == "cancelled":
        head = {"verdict": "unreachable", "title": abort["detail"], "summary": f"已发送 {budget.sent} 次请求。"}
    else:
        head = headline(findings, stopped, trouble[0] if cause and trouble else None)
    report = {
        "schema": "relay-audit/report",
        "schema_version": SCHEMA_VERSION,
        "tool_version": __version__,
        "started_at": started,
        "finished_at": _now(),
        "target": {"host": cfg.host, "base_url": cfg.base_url, "model": cfg.model,
                   "model_name": profile.name},
        "mode": cfg.mode,
        "rules": {"documented": RULES_RECORDED, "measured": MEASURED},
        "prompt_bank": bank.name,
        "seed": str(seed),
        "aborted": abort,
        "stopped_early": stopped,
        "headline": head,
        "trouble": trouble,
        "dimensions": dimensions(findings),
        "findings": [finding_dict(f) for f in findings],
        "requests": {"sent": budget.sent, "cap": budget.cap},
        "usage": {"input_tokens": sum(r.total_input for _, r in sent),
                  "output_tokens": sum(r.tokens("output_tokens") for _, r in sent)},
        "exchanges": transcript.exchanges,
        "notice": "结果仅反映本次检测时的状态。",
    }
    return Redactor([cfg.key]).jsonish(report)


def _whole_run(ctx: Context, findings: list[Finding], sent: list[tuple[dict, Reply]], budget: RequestBudget) -> list[Finding]:
    """The checks that read every reply of the run instead of asking for one."""
    target = ctx.target
    # What a stock answer led to says nothing about the model behind it.
    findings = [_undecided(f) if target.canned & set(f.evidence) else f for f in findings]
    real = [(body, reply) for body, reply in sent if reply.exchange not in target.canned]
    findings = signature.reused(findings, [reply for _, reply in real])
    whole = [protocol.model_name(ctx.cfg.model, real), protocol.message_ids(real), protocol.extras(real),
             protocol.errors(real), billing.totals(ctx), *billing.charges(real),
             *protocol.speed(real, ctx.shared.get("stream"))]
    if target.canned and not any(reply.ok for _, reply in real):
        whole = [unknown(f.check, CANNED) for f in whole]
    if budget.stopped or budget.halted:  # nothing to read because the run ended, not because the relay hid it
        whole = [skipped(f.check, CUT_SHORT) if f.verdict is Verdict.UNKNOWN and not f.evidence else f for f in whole]
    return signature.weigh([*findings, *whole, _success(budget, target)])


def _run_family(name: str, ctx: Context) -> list[Finding]:
    _, run, _, owned = FAMILIES[name]
    findings: list[Finding] = []
    why = "本次没有得到结果"
    missing = unknown
    try:
        for finding in run(ctx):
            findings.append(finding)
    except Cancelled:
        raise
    except BudgetExceeded:
        missing, why = skipped, CUT_SHORT
    except Exception as exc:  # hostile replies must not end the run
        why = f"响应内容无法解析（{type(exc).__name__}）"
    done = {f.check for f in findings}
    return findings + [missing(c, why) for c in owned if c not in done and included(c, ctx.cfg.mode)]


def _undecided(finding: Finding) -> Finding:
    if finding.verdict not in (Verdict.PASS, Verdict.ANOMALY):
        return finding
    return unknown(finding.check, CANNED, evidence=finding.evidence)


def _success(budget: RequestBudget, target: Session) -> Finding:
    failed = [(exchange, failure) for exchange, failure, _ in target.failures if KINDS[failure.kind].general]
    kinds = Counter(failure.name for _, failure in failed)
    good = budget.sent - len(failed)
    named = "、".join(f"{name} {n} 次" for name, n in kinds.most_common())
    return info("success_rate", f"{100 * good / budget.sent:.0f}%（{good}/{budget.sent}）{f'；{named}' if named else ''}",
                observed={"requests": budget.sent, "failures": dict(kinds)}, evidence=[exchange for exchange, _ in failed][:8])
