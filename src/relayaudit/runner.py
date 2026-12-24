"""Run orchestration: preflight, every probe family in random order, one
report. One request is in flight at a time, from start to end. A family that
fails degrades to unknown findings; it never takes the rest of the run down
with it."""

import random
import secrets
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import __version__
from .baselines import BUILT
from .budget import BudgetExceeded, Cancelled, RequestBudget
from .catalog import CHECKS, included
from .config import MODES, PACE_S, Config, planned_requests
from .http import HTTPClient, proxy_for
from .judge import dimensions, headline
from .models import CALIBRATED_ON, RULES_RECORDED, profile_for
from .probes import Context, billing, conversation, features, injection, protocol, sampling, signature, tools
from .prompts import PromptBank
from .redact import Redactor
from .session import Reply, Session
from .transcript import Transcript
from .verdict import BASES, Finding, Verdict, info, skipped, unknown

SCHEMA_VERSION = 1
# name: (what it does, how, the mode it belongs to, the checks it owns)
FAMILIES = {
    "injection": ("看有没有偷加内容", injection.run, "standard", ("hidden_content", "self_report")),
    "protocol": ("看回答是怎么送回来的", protocol.run, "standard",
                 ("stream_delivery", "output_tokens", "unknown_model", "param_rule")),
    "signature": ("核对签名", signature.run, "standard", signature.RELAY_CHECKS + signature.OFFICIAL_CHECKS),
    "billing": ("核对用量和缓存", billing.run, "standard",
                ("token_shapes", "max_tokens", "system_prompt", "fresh_reply", "cache_read")),
    "tools": ("试试工具", tools.run, "standard", ("tool_call",)),
    "conversation": ("连续聊天，读长文章", conversation.run, "deep", ("cache_multiturn", "history", "long_context")),
    "sampling": ("多问几次，看会不会换模型", sampling.run, "deep", ("signature_samples", "effort_levels")),
    "features": ("看图、读 PDF、联网", features.run, "deep", ("image_base64", "pdf_base64", "web_search")),
}
NOT_IN_MODE = "深度检测才测"
CANNED = "收到的是自动回复，看不出来"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _abort_reason(reply: Reply) -> tuple[str, str]:
    if reply.status == 0:
        detail = reply.problems[0] if reply.problems else ""
        if "内网" in detail:
            return "blocked", detail
        return "network", f"连不上这个地址，请检查有没有填错。{detail}"
    if reply.status in (401, 403):
        return "auth", f"Key 不对，或者不能用这个模型（{reply.why()}）"
    if reply.status in (400, 404):
        return "rejected", f"最简单的请求也被拒绝了，请检查地址和模型（{reply.why()}）"
    if reply.status in (402, 429):
        return "quota", f"余额不够，或者被限流了（{reply.why()}）"
    if reply.status == 200:
        return "protocol", "这个地址返回的不是 Claude 接口的格式。请确认填的是 Claude（Anthropic）接口，不是 OpenAI 格式的"
    return "upstream", f"中转暂时用不了（{reply.why()}）"


def run_audit(cfg: Config, *, on_progress=None, cancel=None, bank: PromptBank | None = None,
              seed: int | None = None, target_client=None, official_client=None,
              sleep=time.sleep) -> dict:
    """Audit one endpoint and return the report dict (see docs/report-v1.schema.json)."""
    bank = bank or PromptBank.builtin()
    seed = secrets.randbits(48) if seed is None else seed
    rng = random.Random(seed)
    profile = profile_for(cfg.model)
    budget = RequestBudget(cfg.max_target_requests, cfg.deadline, cancel=cancel)
    transcript = Transcript()
    started = _now()

    within = MODES[:MODES.index(cfg.mode) + 1]
    # A fixed order is itself a fingerprint a relay could match on. Injection
    # stays first because later families read its token surplus.
    rest = [name for name, (_, _, level, _) in FAMILIES.items() if level in within and name != "injection"]
    rng.shuffle(rest)
    plan = ["injection", *rest]
    state = {"step": "看看能不能连上", "planned": planned_requests(cfg.mode, bool(cfg.official_key))}

    def report_progress():
        if on_progress:
            on_progress({**state, "requests": budget.target_calls})

    def client_for(url: str, block_private: bool) -> HTTPClient:
        return HTTPClient(url, proxy=proxy_for(urlsplit(url).hostname or ""), timeout=cfg.timeout,
                          max_bytes=cfg.max_response_bytes, block_private=block_private)

    target = Session("target", target_client or client_for(cfg.base_url, cfg.block_private), cfg.key,
                     budget, transcript, auth=cfg.auth, sleep=sleep, pace=PACE_S,
                     on_request=lambda *_: report_progress())
    official = Session("official", official_client or client_for(cfg.official_base_url, False),
                       cfg.official_key, budget, transcript, sleep=sleep) if cfg.official_key else None
    ctx = Context(cfg, profile, target, official, bank, rng)

    sent: list[tuple[dict, Reply]] = []
    send = target.messages

    def recorded(body: dict, purpose: str, **kw) -> Reply:
        reply = send(body, purpose, **kw)
        sent.append((body, reply))
        return reply

    target.messages = recorded

    findings: list[Finding] = []
    abort = None
    try:
        report_progress()
        first = injection.opening(ctx)
        if not first.ok:
            code, detail = _abort_reason(first)
            abort = {"code": code, "detail": detail}
        else:
            for name in plan:
                state["step"] = FAMILIES[name][0]
                report_progress()
                findings += _run_family(name, ctx)
            # What a stock answer led to says nothing about the model behind it.
            findings = [_undecided(f) if target.canned & set(f.evidence) else f for f in findings]
            sent = [(body, reply) for body, reply in sent if reply.exchange not in target.canned]
            findings = signature.reused(findings, [reply for _, reply in sent])
            whole = [protocol.identity(cfg.model, sent), protocol.extras(sent), billing.charges(sent),
                     protocol.speed(sent, ctx.shared.get("stream"))]
            if target.canned and not any(reply.ok for _, reply in sent):
                whole = [unknown(f.check, CANNED) for f in whole]
            findings += [*whole, _trouble(budget)]
        state["step"] = "整理报告"
        report_progress()
    except Cancelled:
        abort = {"code": "cancelled", "detail": "检测已取消"}

    seen = {f.check for f in findings}
    for check in CHECKS.values():
        if check.id not in seen:
            why = NOT_IN_MODE if not included(check.id, cfg.mode) else "没有做到这一项"
            findings.append(skipped(check.id, why))
    order = list(CHECKS)
    findings = sorted(findings, key=lambda f: order.index(f.check))

    if abort:
        title = "检测已取消" if abort["code"] == "cancelled" else "没有测成"
        head = {"verdict": "unreachable", "title": title, "summary": abort["detail"]}
    else:
        head = headline(findings, budget.stopped, canned=bool(target.canned))
    usage = {"input_tokens": sum(r.total_input for _, r in sent),
             "output_tokens": sum(r.tokens("output_tokens") for _, r in sent)}
    report = {
        "schema": "relay-audit/report",
        "schema_version": SCHEMA_VERSION,
        "tool_version": __version__,
        "started_at": started,
        "finished_at": _now(),
        "target": {"host": cfg.host, "base_url": cfg.base_url, "model": cfg.model,
                   "model_name": profile.name},
        "mode": cfg.mode,
        "official_comparison": official is not None,
        "rules": {"recorded": RULES_RECORDED, "snapshot": BUILT, "calibrated": CALIBRATED_ON},
        "prompt_bank": bank.name,
        "seed": str(seed),
        "aborted": abort,
        "stopped_early": budget.stopped,
        "headline": head,
        "dimensions": dimensions(findings),
        "findings": [_finding_dict(f) for f in findings],
        "requests": {"target": budget.target_calls, "official": budget.official_calls, "cap": budget.cap},
        "usage": usage,
        "exchanges": transcript.exchanges,
        "notice": "只代表这一次的结果，换个时间再测可能不一样。",
    }
    return Redactor([cfg.key, cfg.official_key or ""]).jsonish(report)


def _run_family(name: str, ctx: Context) -> list[Finding]:
    _, run, _, owned = FAMILIES[name]
    findings: list[Finding] = []
    why = "这次没有得到结果"
    missing = unknown
    try:
        for finding in run(ctx):
            findings.append(finding)
    except Cancelled:
        raise
    except BudgetExceeded:
        missing, why = skipped, "中途停了，没有做到这一项"
    except Exception as exc:  # hostile replies must not end the run
        why = f"返回的内容处理不了（{type(exc).__name__}）"
    done = {f.check for f in findings}
    return findings + [missing(c, why) for c in owned if c not in done]


def _undecided(finding: Finding) -> Finding:
    if finding.verdict not in (Verdict.PASS, Verdict.ANOMALY):
        return finding
    return unknown(finding.check, CANNED, evidence=finding.evidence)


def _trouble(budget: RequestBudget) -> Finding:
    count = budget.failures
    return info("transient_errors", f"{budget.target_calls} 次请求，{f'{count} 次出错' if count else '没有出错'}",
                observed={"failures": count, "requests": budget.target_calls})


def _finding_dict(finding: Finding) -> dict:
    check = CHECKS[finding.check]
    return {
        "id": check.id, "dimension": check.dimension, "title": check.title, "what": check.what,
        "problem": check.problem if finding.severity else "",
        "verdict": finding.verdict.value, "severity": finding.severity, "detail": finding.detail,
        "basis": finding.basis, "basis_name": BASES[finding.basis],
        "observed": finding.observed, "expected": finding.expected,
        "advice": check.advice if finding.severity else "",
        "evidence": list(dict.fromkeys(finding.evidence)),
    }
