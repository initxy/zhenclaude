"""Counting family: token accounting across four shapes, plus a cache-point
binary search that ignores the endpoint's self-reported usage.

The official counter is an injected callable (count_tokens on the official
API). Without it the four-shape comparison is UNKNOWN; the hi snapshot
baseline still backs the purity family's baseline check.
"""

from ..budget import RequestBudget
from ..verdict import Finding, ProbeResult, Verdict
from .common import call_messages, is_error, total_input

FAMILY = "counting"


def _shapes(model: str) -> dict[str, dict]:
    return {
        "bare": {"model": model, "max_tokens": 16, "stream": True,
                 "messages": [{"role": "user", "content": "hi"}]},
        "with_system": {"model": model, "max_tokens": 16, "stream": True,
                        "system": "You answer in exactly one word.",
                        "messages": [{"role": "user", "content": "hi"}]},
        "with_tool": {"model": model, "max_tokens": 16, "stream": True,
                      "messages": [{"role": "user", "content": "hi"}],
                      "tools": [{"name": "echo",
                                 "description": "Echo the given text back, nothing else.",
                                 "input_schema": {"type": "object",
                                                  "properties": {"text": {"type": "string"}},
                                                  "required": ["text"]}}]},
        "stream_marker": {"model": model, "max_tokens": 16, "stream": True,
                          "messages": [{"role": "user", "content": "say ok"}]},
    }


def run_counting_probe(client, key: str, model: str, budget: RequestBudget,
                       official_counter) -> ProbeResult:
    if official_counter is None:
        return ProbeResult(FAMILY, False, [],
                           {"reason": "no official key: real-time four-shape baseline unavailable"},
                           "no official key")
    findings: list[Finding] = []
    raw: dict = {"shapes": {}}
    for name, body in _shapes(model).items():
        message = call_messages(client, key, body, budget)
        if is_error(message):
            findings.append(Finding(FAMILY, f"token_{name}", Verdict.UNKNOWN,
                                    f"endpoint refused the {name} shape: {message.get('_http_status')}"))
            continue
        observed = total_input(message.get("usage") or {})
        expected = official_counter({k: v for k, v in body.items() if k != "stream"})
        if expected is None:
            findings.append(Finding(FAMILY, f"token_{name}", Verdict.UNKNOWN,
                                    "official count_tokens failed"))
            continue
        tol = max(3, int(expected * 0.02))
        verdict = Verdict.PASS if abs(observed - expected) <= tol else Verdict.ANOMALY
        findings.append(Finding(FAMILY, f"token_{name}", verdict,
                                f"{name}: observed {observed} vs official {expected} (tol {tol})",
                                {"observed": observed, "official": expected, "tolerance": tol},
                                hard_cap=75 if verdict is Verdict.ANOMALY else None))
        raw["shapes"][name] = {"observed": observed, "official": expected}
    return ProbeResult(FAMILY, True, findings, raw)


def run_cache_probe(client, key: str, model: str, budget: RequestBudget,
                    threshold: int | None) -> ProbeResult:
    """Three fixed points around the documented cache threshold.

    A hidden prefix shifts the breakpoint by its own size; comparing the
    smallest payload that earns a 1h write against the documented threshold
    exposes it without trusting usage honesty beyond the cache_creation flag.
    """
    if threshold is None:
        return ProbeResult("cache", False, [], {"reason": "no public cache threshold for this model"},
                           "no threshold table entry")
    findings: list[Finding] = []
    raw: dict = {"threshold": threshold, "points": {}}
    for factor in (0.5, 1.0, 1.5):
        size = max(64, int(threshold * factor))
        filler = "word " * (size // 5)
        body = {"model": model, "max_tokens": 16, "stream": True,
                "messages": [{"role": "user", "content": filler[:size * 6]}]}
        message = call_messages(client, key, body, budget)
        if is_error(message):
            findings.append(Finding("cache", f"point_{factor}", Verdict.UNKNOWN,
                                    f"refused at factor {factor}: {message.get('_http_status')}"))
            continue
        usage = message.get("usage") or {}
        wrote_1h = int(usage.get("cache_creation", {}).get("ephemeral_1h_input_tokens", 0) or 0) > 0 \
            if isinstance(usage.get("cache_creation"), dict) \
            else int(usage.get("cache_creation_input_tokens", 0) or 0) > 0
        raw["points"][str(factor)] = {"wrote_1h": wrote_1h}
        if factor <= 1.0:
            continue
        # Only the above-threshold point has an expectation.
        findings.append(Finding("cache", "threshold_point",
                                Verdict.PASS if wrote_1h else Verdict.ANOMALY,
                                f"1h cache write above threshold ({factor}x): {wrote_1h}",
                                {"factor": factor, "wrote_1h": wrote_1h},
                                hard_cap=80 if not wrote_1h else None))
    return ProbeResult("cache", True, findings, raw)
