"""Run orchestration: every family in a fixed order under one target budget.

A probe that runs out of budget degrades to UNKNOWN findings instead of
failing the run, so the report always says what was and was not measured.
"""

from .budget import BudgetExceeded, RequestBudget
from .config import Config
from .http import HTTPClient
from .probes import counting, fingerprint, purity, signature, stability
from .probes.official import OfficialCounter
from .scoring import score
from .verdict import Finding, ProbeResult, Verdict


def _guard(family: str, fn) -> ProbeResult:
    try:
        return fn()
    except BudgetExceeded as exc:
        return ProbeResult(family, False,
                           [Finding(family, "budget", Verdict.UNKNOWN, str(exc))],
                           {"reason": str(exc)}, "request budget exhausted")
    except OSError as exc:
        return ProbeResult(family, False,
                           [Finding(family, "network", Verdict.UNKNOWN, str(exc))],
                           {"reason": str(exc)}, "network failure")


def run_all(cfg: Config, target: HTTPClient, official: HTTPClient | None,
            deadline_s: float) -> dict:
    budget = RequestBudget(cfg.max_target_requests, deadline_s)
    counter = OfficialCounter(official, cfg.official_key, budget) \
        if official is not None and cfg.official_key else None
    model = cfg.target.model
    results: list[ProbeResult] = []

    results.append(_guard("purity", lambda: purity.run_purity_probe(
        target, cfg.target.key, model, budget, counter)))
    if counter is not None:
        results.append(_guard("counting", lambda: counting.run_counting_probe(
            target, cfg.target.key, model, budget, counter)))
    else:
        results.append(ProbeResult("counting", False, [],
                                   {"reason": "no official key"}, "no official key"))
    threshold = counting_known_threshold(model)
    if threshold is not None:
        from .baselines import CACHE_MIN_TOKENS
        results.append(_guard("cache", lambda: counting.run_cache_probe(
            target, cfg.target.key, model, budget, CACHE_MIN_TOKENS[model].value)))
    if counter is not None:
        def signature_run():
            evidence = signature.run_signature_probe(
                target, cfg.target.key, official, cfg.official_key, budget, model)
            return ProbeResult(
                "signature", evidence.get("available", False),
                [Finding("signature", "binding_replay",
                         Verdict.PASS if evidence.get("available") else Verdict.UNKNOWN,
                         "replay evidence collected", evidence)],
                evidence, evidence.get("unavailable_reason"))
        results.append(_guard("signature", signature_run))
    else:
        results.append(ProbeResult("signature", False, [],
                                   {"reason": "no official key"}, "no official key"))
    results.append(_guard("stability", lambda: stability.run_stability_probe(
        target, cfg.target.key, model, budget)))

    # Channel signals reuse the headers of the first successful target reply.
    headers, message_id = {}, None
    for result in results:
        hi = result.raw.get("hi") if isinstance(result.raw, dict) else None
        if isinstance(hi, dict) and hi.get("response_headers"):
            headers, message_id = hi["response_headers"], hi.get("message_id")
            break
    results.append(fingerprint.identify(headers, message_id))

    summary = score(results)
    return {
        "tool": "relay-audit",
        "model": model,
        "probes": [_serialize(r) for r in results],
        "score": summary,
        "requests": {"target": budget.target_calls, "official": budget.official_calls,
                     "cap": cfg.max_target_requests},
        "wording": "findings cover this run's requests only; no claim of absolute authenticity",
    }


def counting_known_threshold(model: str) -> int | None:
    from .baselines import CACHE_MIN_TOKENS
    entry = CACHE_MIN_TOKENS.get(model)
    return entry.value if entry else None


def _serialize(result: ProbeResult) -> dict:
    return {
        "family": result.family,
        "available": result.available,
        "unavailable_reason": result.unavailable_reason,
        "findings": [
            {"check": f.check, "verdict": f.verdict.value, "detail": f.detail,
             "evidence": f.evidence, "hard_cap": f.hard_cap}
            for f in result.findings
        ],
        "raw": result.raw,
    }
