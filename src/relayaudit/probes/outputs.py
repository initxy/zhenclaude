"""Two output controls ordinary clients use: stop sequences and structured
JSON. The structured request also carries a small deterministic quality
canary in deep mode. Wrong answers indicate capability degradation, not a
particular substitute model."""

import json
from collections.abc import Iterator

from ..verdict import Finding, anomaly, passed, unknown
from . import Context


def run(ctx: Context) -> Iterator[Finding]:
    yield _stop_sequence(ctx)
    yield from _structured(ctx)


def _stop_sequence(ctx: Context) -> Finding:
    check = "stop_sequence"
    body = ctx.body("Please output the word ALPHA and then the word OMEGA, with a space between them.",
                    max_tokens=128, effort=None, stop_sequences=["OMEGA"])
    reply = ctx.target.messages(body, "输出控制 · stop_sequences")
    kw = dict(evidence=[reply.exchange], basis="documented", expected={"stop_reason": "stop_sequence", "stop_sequence": "OMEGA"},
              observed={"status": reply.status, "stop_reason": reply.stop_reason,
                        "stop_sequence": (reply.message or {}).get("stop_sequence")})
    if not reply.ok:
        return unknown(check, f"请求未成功（{reply.why()}）", **kw)
    if reply.stop_reason == "stop_sequence" and (reply.message or {}).get("stop_sequence") == "OMEGA" \
            and "OMEGA" not in reply.text:
        return passed(check, "在停止序列 OMEGA 处停止", **kw)
    if "OMEGA" in reply.text:
        return anomaly(check, "minor", f"回答包含 OMEGA，但未按停止序列停止（stop_reason={reply.stop_reason or '缺失'}）", **kw)
    return unknown(check, f"模型未生成 OMEGA，无法验证停止序列（stop_reason={reply.stop_reason or '缺失'}）", **kw)


def _structured(ctx: Context) -> Iterator[Finding]:
    product_left, product_right = ctx.rng.randint(13, 29), ctx.rng.randint(7, 19)
    modulus, divisor = ctx.rng.randint(80, 140), ctx.rng.randint(7, 13)
    product, remainder = product_left * product_right, modulus % divisor
    schema = {"type": "object", "properties": {"product": {"type": "integer"}, "remainder": {"type": "integer"}},
              "required": ["product", "remainder"], "additionalProperties": False}
    question = (f"For the delivery audit, calculate {product_left} * {product_right} and {modulus} modulo {divisor}. "
                "Return both integer results in the requested JSON object.")
    body = ctx.body(question, max_tokens=1024, effort=None,
                    output_config={"format": {"type": "json_schema", "schema": schema}})
    reply = ctx.target.messages(body, "输出控制 · JSON Schema")
    if reply.stop_reason == "schema_enforcement_failed":
        # The documented failure is transient; one identical resend is enough.
        reply = ctx.target.messages(body, "输出控制 · JSON Schema 重试")
    evidence = [reply.exchange]
    kw = dict(evidence=evidence, basis="documented", expected={"valid_json": True, "schema": schema},
              observed={"status": reply.status, "stop_reason": reply.stop_reason, "reply": reply.text[:300]})
    if not reply.ok:
        yield unknown("structured_output", f"请求未成功（{reply.why()}）", **kw)
    elif reply.stop_reason == "schema_enforcement_failed":
        yield unknown("structured_output", "连续两次未能满足 JSON Schema，未执行工具或进一步判断", **kw)
    elif reply.stop_reason in ("refusal", "max_tokens", "pause_turn") or not reply.text:
        yield unknown("structured_output", reply.no_answer() or f"输出未正常完成（stop_reason={reply.stop_reason}），不能判定 Schema 是否生效", **kw)
    else:
        try:
            value = json.loads(reply.text)
        except (ValueError, TypeError):
            value = None
        valid = isinstance(value, dict) and set(value) == {"product", "remainder"} \
            and all(isinstance(value[k], int) and not isinstance(value[k], bool) for k in value)
        kw["observed"]["value"] = value
        if valid:
            yield passed("structured_output", "返回符合 Schema 的 JSON 对象", **kw)
        else:
            yield anomaly("structured_output", "minor", "请求携带 JSON Schema，响应不是符合 Schema 的 JSON 对象", **kw)

    if ctx.cfg.mode != "deep":
        return
    expected = {"product": product, "remainder": remainder}
    quality_kw = dict(evidence=evidence, basis="observed", expected=expected,
                      observed={"reply": reply.text[:300] if reply.ok else reply.why()})
    if not reply.ok or reply.stop_reason in ("refusal", "schema_enforcement_failed", "max_tokens", "pause_turn"):
        yield unknown("quality_canary", "没有可评分的结构化答案", **quality_kw)
        return
    try:
        value = json.loads(reply.text)
    except (ValueError, TypeError):
        value = None
    if not isinstance(value, dict):
        yield unknown("quality_canary", "答案不是 JSON，无法评分", **quality_kw)
    elif value.get("product") == product and value.get("remainder") == remainder:
        yield passed("quality_canary", "乘法与余数题均正确", **quality_kw)
    else:
        yield anomaly("quality_canary", "minor", "确定性算术题答错；可能是能力降级、参数被改写或采样波动", **quality_kw)
