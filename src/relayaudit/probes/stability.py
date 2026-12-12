"""Stability family: stream mechanics, usage consistency, error fingerprints.

A relay that buffers the whole answer and re-chunks it into equal-width
pieces, reorders SSE events, lies in usage or rewrites the official error
shape loses fidelity even when its text looks right.
"""

import json

from ..budget import RequestBudget
from ..verdict import Finding, ProbeResult, Verdict
from .capture import decode
from .common import ANTHROPIC_VERSION, call_messages, is_error, minimal_body

FAMILY = "stability"
REQUIRED_EVENT_ORDER = ("message_start", "content_block_start",
                        "content_block_delta", "content_block_stop", "message_delta", "message_stop")


def _raw_stream(client, key: str, body: dict, budget: RequestBudget):
    budget.target_request()
    status, headers, chunks = client.post_stream(
        "/v1/messages",
        {"content-type": "application/json", "anthropic-version": ANTHROPIC_VERSION,
         "x-api-key": key, "accept-encoding": "identity"},
        json.dumps(body).encode())
    raw = decode(b"".join(chunks), headers.get("content-encoding")).decode("utf-8", "replace")
    return status, raw


def _events(raw: str) -> list[dict]:
    events = []
    for line in raw.splitlines():
        if line.startswith("data:"):
            try:
                events.append(json.loads(line[5:].strip()))
            except ValueError:
                continue
    return events


def _chunk_widths(raw: str) -> list[int]:
    """Widths of text deltas, in characters. Equal widths across many deltas
    is the buffered-rewrite signature; a real stream varies."""
    widths = []
    for event in _events(raw):
        if event.get("type") == "content_block_delta" \
                and event.get("delta", {}).get("type") == "text_delta":
            widths.append(len(event["delta"].get("text", "")))
    return widths


def run_stability_probe(client, key: str, model: str, budget: RequestBudget) -> ProbeResult:
    findings: list[Finding] = []
    raw: dict = {}

    status, stream_raw = _raw_stream(client, key, minimal_body(model, max_tokens=64), budget)
    if status != 200:
        return ProbeResult(FAMILY, False, [], {"status": status},
                           f"stream probe refused: {status}")
    events = _events(stream_raw)
    kinds = [e.get("type") for e in events]
    raw["event_count"] = len(kinds)

    positions = [next((i for i, k in enumerate(kinds) if k == name), -1)
                 for name in REQUIRED_EVENT_ORDER]
    ordered = all(positions[i] >= 0 and positions[i] < positions[i + 1]
                  for i in range(len(positions) - 1))
    findings.append(Finding(FAMILY, "sse_order",
                            Verdict.PASS if ordered else Verdict.ANOMALY,
                            "canonical event order with a message_stop frame" if ordered
                            else "missing or reordered SSE events",
                            {"order": kinds[:12]}, hard_cap=70 if not ordered else None))

    widths = _chunk_widths(stream_raw)
    enough = len(widths) >= 6
    uniform = enough and len(set(widths)) == 1
    findings.append(Finding(FAMILY, "fake_stream",
                            Verdict.ANOMALY if uniform else Verdict.PASS,
                            f"text delta widths uniform across {len(widths)} deltas" if uniform
                            else f"varied delta widths ({len(widths)} deltas)",
                            {"widths_sample": widths[:10]}, hard_cap=70 if uniform else None))

    assembled = call_messages(client, key, minimal_body(model, max_tokens=16), budget)
    if is_error(assembled):
        findings.append(Finding(FAMILY, "usage_consistency", Verdict.UNKNOWN,
                                f"follow-up refused: {assembled.get('_http_status')}"))
    else:
        usage = assembled.get("usage") or {}
        output = int(usage.get("output_tokens", 0) or 0)
        plausible = output > 0 and output <= 64
        findings.append(Finding(FAMILY, "usage_consistency",
                                Verdict.PASS if plausible else Verdict.ANOMALY,
                                f"output_tokens={output}",
                                {"usage": usage}, hard_cap=75 if not plausible else None))

    # Error fingerprints: an unknown model and max_tokens=-1 must behave like
    # the official API's error shape, not a 200 with a fallback model.
    bad_model = call_messages(client, key,
                              {"model": "claude-nonexistent-model-0", "max_tokens": 16,
                               "stream": True,
                               "messages": [{"role": "user", "content": "hi"}]}, budget)
    raw["bad_model_status"] = bad_model.get("_http_status")
    model_refused = bad_model.get("_http_status", 200) >= 400
    findings.append(Finding(FAMILY, "error_unknown_model",
                            Verdict.PASS if model_refused else Verdict.ANOMALY,
                            f"unknown model answered with {bad_model.get('_http_status')}",
                            {"status": bad_model.get("_http_status"),
                             "returned_model": bad_model.get("model")},
                            hard_cap=60 if not model_refused else None))

    neg = call_messages(client, key, minimal_body(model, max_tokens=-1), budget)
    neg_status = neg.get("_http_status", 200)
    raw["negative_max_tokens_status"] = neg_status
    findings.append(Finding(FAMILY, "error_max_tokens",
                            Verdict.PASS if neg_status >= 400 else Verdict.UNKNOWN,
                            f"max_tokens=-1 answered with {neg_status}",
                            {"status": neg_status}))
    return ProbeResult(FAMILY, True, findings, raw)
