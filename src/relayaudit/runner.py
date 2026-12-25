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
from .config import MODES, Config
from .failures import KINDS, Failure, summarise
from .http import HTTPClient, proxy_for
from .judge import dimensions, finding_dict, headline
from .models import RULES_RECORDED, profile_for
from .official import client_for, official_counts
from .probes import Context, behavior, billing, conversation, features, injection, outputs, protocol, security, signature, tokenizer, tools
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
                 ("sse_events", "stream_nonstream", "stream_timing", "output_tokens", "unknown_model", "param_rule", "effort")),
    "outputs": ("停止序列与结构化输出", outputs.run, "standard",
                ("stop_sequence", "structured_output", "quality_canary")),
    "signature": ("思考签名", signature.run, "standard", signature.CHECKS),
    "billing": ("用量与缓存", billing.run, "standard", ("max_tokens", "system_prompt", "fresh_reply", "cache_read")),
    "tools": ("工具调用", tools.run, "standard", ("tool_call", "parallel_tools", "tool_choice_none")),
    "conversation": ("多轮对话与长上下文", conversation.run, "deep", ("cache_multiturn", "history", "long_context")),
    "features": ("扩展能力", features.run, "deep", ("image_base64", "pdf_base64", "web_search")),
    "security": ("可选内容安全", security.run, "security",
                 ("security_prompt_extraction", "security_indirect_injection", "security_tool_result")),
    "behavior": ("可选行为采样", behavior.run, "behavior", ("behavior_fingerprint",)),
    "tokenizer": ("可选官方分词对照", tokenizer.run, "official", ("tokenizer_families",)),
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
              seed: int | None = None, client=None, sleep=time.sleep, official_client=None) -> dict:
    """Run one or more complete rounds. Rounds stop after an interrupted or
    unreachable run; request and failure limits still apply independently to
    each round, and the report retains every round's worst result."""
    reports = []
    for round_number in range(cfg.repeat):
        round_seed = None if seed is None else seed + round_number
        report = _run_once(cfg, on_progress=on_progress, cancel=cancel, bank=bank, seed=round_seed,
                           client=client, sleep=sleep, official_client=official_client)
        reports.append(report)
        if cfg.repeat == 1 or report["aborted"] or report["stopped_early"] or round_number == cfg.repeat - 1:
            break
        if cancel is not None and cancel.is_set():
            reports[-1]["aborted"] = {"code": "cancelled", "detail": "检测已取消"}
            reports[-1]["headline"] = {"verdict": "unreachable", "title": "检测已取消",
                                       "summary": f"已发送 {reports[-1]['requests']['sent']} 次请求。"}
            break
        if cfg.repeat_delay:
            _wait_between_rounds(cfg.repeat_delay, cancel, sleep)
        if cancel is not None and cancel.is_set():
            reports[-1]["aborted"] = {"code": "cancelled", "detail": "检测已取消"}
            reports[-1]["headline"] = {"verdict": "unreachable", "title": "检测已取消",
                                       "summary": f"已发送 {reports[-1]['requests']['sent']} 次请求。"}
            break
    return reports[0] if len(reports) == 1 else _merge_rounds(reports, cfg)


def _wait_between_rounds(seconds: float, cancel, sleep) -> None:
    remaining = float(seconds)
    while remaining > 0:
        if cancel is not None and cancel.is_set():
            return
        step = min(1.0, remaining)
        sleep(step)
        remaining -= step


def _run_once(cfg: Config, *, on_progress=None, cancel=None, bank: PromptBank | None = None,
              seed: int | None = None, client=None, sleep=time.sleep, official_client=None) -> dict:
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
    rest = []
    for name, (_, _, level, _) in FAMILIES.items():
        if name == "injection":
            continue
        if level == "security":
            enabled = cfg.security
        elif level == "behavior":
            enabled = cfg.fingerprint_samples > 0
        elif level == "official":
            enabled = bool(cfg.official_key)
        else:
            enabled = level in within
        if enabled:
            rest.append(name)
    rng.shuffle(rest)
    plan = ["injection", *rest]
    state = {"step": "连通性", "note": None, "planned": cfg.planned_requests}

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
    target = Session(client, cfg.key, budget, transcript, auth=cfg.auth, sleep=sleep, pace=cfg.pace_s,
                     on_request=sending, on_wait=waiting)
    other_target = Session(client, cfg.other_key, budget, transcript, auth=cfg.auth, sleep=sleep, pace=cfg.pace_s,
                           on_request=sending, on_wait=waiting) if cfg.other_key else None
    ctx = Context(cfg, profile, target, bank, rng)
    ctx.shared["official_reference"] = {"enabled": bool(cfg.official_key), "counts": [], "families": [], "error": None}
    if cfg.official_key:
        ctx.shared["official_client"] = official_client or client_for(cfg)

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
            findings = _whole_run(ctx, findings, sent, budget, official_client=official_client,
                                  other_target=other_target)
            cause = budget.cause if budget.halted else None
        state["step"] = "生成报告"
        report_progress()
    except Cancelled:
        abort = {"code": "cancelled", "detail": "检测已取消"}

    stopped = budget.stopped or (budget.halted if cause else None)
    seen = {f.check for f in findings}
    for check in CHECKS.values():
        if check.id not in seen:
            enabled = included(check.id, cfg.mode, security=cfg.security,
                               fingerprint=cfg.fingerprint_samples > 0, compare=bool(cfg.other_key),
                               official=bool(cfg.official_key))
            optional_off = check.level in ("security", "behavior", "compare", "official") and not enabled
            findings.append(skipped(check.id, "未启用该可选检测" if optional_off
                                    else CUT_SHORT if enabled and stopped else NOT_IN_MODE if not enabled else "未执行到此项"))
    order = list(CHECKS)
    findings = sorted(findings, key=lambda f: order.index(f.check))

    trouble = _trouble(target, cause)
    attempts = [*target.attempts, *(other_target.attempts if other_target else [])]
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
        "usage": {"input_tokens": sum(r.total_input for _, r in attempts),
                  "output_tokens": sum(r.tokens("output_tokens") for _, r in attempts)},
        "exchanges": transcript.exchanges,
        "official_reference": ctx.shared["official_reference"],
        "balance_reconciliation": _balance(cfg, attempts),
        "notice": "结果仅反映本次检测时的状态。",
    }
    return Redactor([key for key in (cfg.key, cfg.official_key, cfg.other_key) if key]).jsonish(report)


def _remap_ids(value, mapping: dict):
    """Rewrite exact exchange ids anywhere in observed/expected JSON, including
    dictionary keys such as official_counts={exchange: tokens}."""
    if isinstance(value, str):
        return mapping.get(value, value)
    if isinstance(value, list):
        return [_remap_ids(v, mapping) for v in value]
    if isinstance(value, dict):
        return {mapping.get(str(k), k): _remap_ids(v, mapping) for k, v in value.items()}
    return value


def _merge_rounds(reports: list[dict], cfg: Config) -> dict:
    """Keep the worst outcome per check and all evidence behind it."""
    # Each transcript starts at T01. Prefix before combining so an evidence id
    # always identifies exactly one request in the multi-round report.
    for number, report in enumerate(reports, 1):
        prefix = f"R{number}-"
        mapping = {e["id"]: prefix + e["id"] for e in report["exchanges"]}
        for exchange in report["exchanges"]:
            exchange["id"] = mapping[exchange["id"]]
        for finding in report["findings"]:
            finding["evidence"] = [mapping.get(e, e) for e in finding["evidence"]]
            finding["observed"] = _remap_ids(finding["observed"], mapping)
            finding["expected"] = _remap_ids(finding["expected"], mapping)
        for trouble in report["trouble"]:
            trouble["evidence"] = [mapping.get(e, e) for e in trouble["evidence"]]
        reference = report.get("official_reference") or {}
        for row in reference.get("counts", []):
            row["evidence"] = mapping.get(row.get("evidence"), row.get("evidence"))
        for row in reference.get("families", []):
            row["evidence"] = mapping.get(row.get("evidence"), row.get("evidence"))

    merged = dict(reports[-1])
    merged["started_at"] = reports[0]["started_at"]
    merged["finished_at"] = reports[-1]["finished_at"]
    merged["requests"] = {"sent": sum(r["requests"]["sent"] for r in reports),
                          "cap": sum(r["requests"]["cap"] for r in reports)}
    merged["usage"] = {"input_tokens": sum(r["usage"]["input_tokens"] for r in reports),
                       "output_tokens": sum(r["usage"]["output_tokens"] for r in reports)}
    merged["exchanges"] = [e for r in reports for e in r["exchanges"]]
    merged["trouble"] = [t for r in reports for t in r["trouble"]]
    merged["rounds"] = [{"number": i, "verdict": r["headline"]["verdict"], "title": r["headline"]["title"],
                         "sent": r["requests"]["sent"], "seed": r["seed"], "stopped_early": r["stopped_early"]}
                        for i, r in enumerate(reports, 1)]
    rank = {"skipped": 0, "info": 1, "pass": 2, "unknown": 3, "warn": 4, "gap": 5, "fail": 6}
    severity_rank = {None: 0, "minor": 1, "major": 2, "critical": 3}
    candidates: dict[str, list[tuple]] = {}
    for number, report in enumerate(reports):
        for row in report["findings"]:
            score = (rank[row["result"]], severity_rank[row["severity"]])
            candidates.setdefault(row["id"], []).append((score, number, dict(row)))
    order = [f["id"] for f in reports[0]["findings"]]
    findings = []
    for check_id in order:
        ordered = sorted(candidates[check_id], key=lambda item: item[0], reverse=True)
        best_score, _, row = ordered[0]
        occurrences = sum(1 for score, _, _ in ordered if score[0] == best_score[0])
        if len(reports) > 1 and row["result"] in ("fail", "warn", "gap") and occurrences > 1:
            row["detail"] += f"（{occurrences}/{len(reports)} 轮出现相同结论）"
        # The evidence behind the selected worst row comes first; otherwise an
        # early clean round can fill the cap before the failing request is listed.
        evidence = list(dict.fromkeys(row["evidence"]))
        for _, _, other in ordered[1:]:
            evidence.extend(e for e in other["evidence"] if e not in evidence)
        row["evidence"] = evidence[:12]
        row["observed"] = {"rounds": [f["observed"] for r in reports for f in r["findings"]
                                     if f["id"] == check_id]}
        findings.append(row)
    merged["findings"] = findings
    merged["dimensions"] = dimensions([_finding_from_row(row) for row in findings])
    stopped = next((r["stopped_early"] for r in reports if r["stopped_early"]), None)
    merged["stopped_early"] = stopped
    aborted_round = next((r for r in reports if r["aborted"]), None)
    merged["aborted"] = aborted_round["aborted"] if aborted_round else None
    if aborted_round:
        merged["headline"] = dict(aborted_round["headline"])
        if len(reports) > 1:
            merged["headline"]["summary"] += f" 共完成 {len(reports)} 轮、{merged['requests']['sent']} 次请求。"
    else:
        merged["headline"] = headline([_finding_from_row(row) for row in findings], stopped)
    official_reports = [r.get("official_reference") or {} for r in reports]
    merged["official_reference"] = {
        "enabled": any(r.get("enabled") for r in official_reports),
        "endpoint": next((r["endpoint"] for r in official_reports if r.get("endpoint")), None),
        "counts": [row for r in official_reports for row in r.get("counts", [])],
        "families": [row for r in official_reports for row in r.get("families", [])],
        "error": next((r.get("error") for r in official_reports if r.get("error")), None),
    }
    balance = merged.get("balance_reconciliation")
    if balance and balance.get("complete"):
        balance["reported_input_tokens"] = merged["usage"]["input_tokens"]
        balance["reported_output_tokens"] = merged["usage"]["output_tokens"]
    merged["notice"] = f"结果包含 {len(reports)} 轮检测，每项保留最差结论；仍不能证明所有流量均经过相同上游。"
    return merged


def _finding_from_row(row: dict) -> Finding:
    bad = row["result"] in ("fail", "warn", "gap")
    return Finding(row["id"], Verdict.ANOMALY if bad else Verdict(row["result"]), row["detail"],
                   basis=row["basis"], severity=row["severity"], observed=row["observed"],
                   expected=row["expected"], evidence=row["evidence"])


def _whole_run(ctx: Context, findings: list[Finding], sent: list[tuple[dict, Reply]], budget: RequestBudget,
               *, official_client=None, other_target=None) -> list[Finding]:
    """The checks that read every reply of the run instead of asking for one."""
    target = ctx.target
    reference = ctx.shared["official_reference"]
    if ctx.cfg.official_key and not (budget.stopped or budget.halted):
        reference = official_counts(ctx.cfg, ctx, sent, client=official_client)
        ctx.shared["official_reference"] = reference
    references = {row["evidence"]: row["input_tokens"] for row in reference.get("counts", [])}
    extra_findings = []
    if other_target is not None and not (budget.stopped or budget.halted):
        try:
            whole_other = billing.cross_key(ctx, other_target)
        except BudgetExceeded:
            # The missing comparison is filled in as not run; the report must
            # still be produced when the cap expires between its three calls.
            whole_other = []
        extra_findings.extend(whole_other)
        target.failures.extend(other_target.failures)
        target.canned |= other_target.canned
        target.stock_answer = target.stock_answer or other_target.stock_answer
    # Every attempt matters for error disclosure and usage; final replies
    # alone omit transient failures and all requests made with Key B.
    attempts = [*target.attempts, *(other_target.attempts if other_target else [])]
    # What a stock answer led to says nothing about the model behind it.
    findings = [_undecided(f) if target.canned & set(f.evidence) else f for f in findings]
    real = [(body, reply) for body, reply in attempts if reply.exchange not in target.canned]
    findings = signature.reused(findings, [reply for _, reply in real])
    whole = [protocol.model_name(ctx.cfg.model, real), protocol.message_ids(real), protocol.extras(real),
             protocol.errors(real), billing.totals(ctx, references), *billing.charges(real),
             *protocol.speed(real, ctx.shared.get("stream")), *extra_findings]
    if ctx.cfg.security:
        whole.append(security.error_disclosure(real))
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
    return findings + [missing(c, why) for c in owned if c not in done and included(
        c, ctx.cfg.mode, ctx.cfg.security, ctx.cfg.fingerprint_samples > 0, bool(ctx.cfg.other_key),
        bool(ctx.cfg.official_key))]


def _undecided(finding: Finding) -> Finding:
    if finding.verdict not in (Verdict.PASS, Verdict.ANOMALY):
        return finding
    return unknown(finding.check, CANNED, evidence=finding.evidence)


def _balance(cfg: Config, sent: list[tuple[dict, Reply]]) -> dict | None:
    if cfg.balance_before is None and cfg.balance_after is None:
        return None
    if cfg.balance_before is None or cfg.balance_after is None:
        return {"complete": False, "before": cfg.balance_before, "after": cfg.balance_after,
                "currency": cfg.balance_currency, "spent": None,
                "note": "需要同时提供检测前后余额；本次仅记录已填写的一侧。"}
    spent = cfg.balance_before - cfg.balance_after
    return {"complete": True, "before": cfg.balance_before, "after": cfg.balance_after,
            "currency": cfg.balance_currency, "spent": round(spent, 8),
            "reported_input_tokens": sum(r.total_input for _, r in sent),
            "reported_output_tokens": sum(r.tokens("output_tokens") for _, r in sent),
            "note": "余额差包含检测期间的其他消费、退款与汇率变化；只作对账线索，不能单独证明用量虚报。"}


def _success(budget: RequestBudget, target: Session) -> Finding:
    failed = [(exchange, failure) for exchange, failure, _ in target.failures if KINDS[failure.kind].general]
    kinds = Counter(failure.name for _, failure in failed)
    good = budget.sent - len(failed)
    named = "、".join(f"{name} {n} 次" for name, n in kinds.most_common())
    return info("success_rate", f"{100 * good / budget.sent:.0f}%（{good}/{budget.sent}）{f'；{named}' if named else ''}",
                observed={"requests": budget.sent, "failures": dict(kinds)}, evidence=[exchange for exchange, _ in failed][:8])
