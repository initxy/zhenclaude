"""One tool round trip in the shape a coding agent sends it: system blocks,
several tools, a cached prefix, a session id and thinking in one request."""

import json
from collections.abc import Iterator

from ..verdict import Finding, anomaly, passed, unknown
from . import Context


def run(ctx: Context) -> Iterator[Finding]:
    yield _round_trip(ctx)


def _request(ctx: Context, name: str, ticket: str) -> dict:
    def tool(name: str, description: str, field: str) -> dict:
        return {"name": name, "description": description, "input_schema": {
            "type": "object", "properties": {field: {"type": "string"}}, "required": [field],
            "additionalProperties": False}}

    tools = [tool("run_command", "Run a shell command in the project folder.", "command"),
             tool("read_file", "Read a text file of the project.", "path"),
             {**tool(name, "Look up a support ticket and return its status.", "ticket"),
              "cache_control": {"type": "ephemeral"}}]
    system = [{"type": "text", "text": "You help with a small software project."},
              {"type": "text", "text": f"The project folder is /srv/{ctx.token(length=6).lower()}.",
               "cache_control": {"type": "ephemeral"}}]
    extra = {"thinking": ctx.profile.thinking} if (ctx.profile.thinking or {}).get("type") == "adaptive" else {}
    return ctx.body(ctx.bank.ask("tool", ctx.rng, tool=name, ticket=ticket), max_tokens=4096, system=system, tools=tools,
                    metadata={"user_id": f"user_{ctx.token(length=16).lower()}"}, **extra)


def _round_trip(ctx: Context) -> Finding:
    check, name = "tool_call", ctx.token("lookup_", 5).lower()
    ticket, status = ctx.token("TK-", 8), ctx.token("STATE-", 8)
    body = _request(ctx, name, ticket)
    first = ctx.target.messages(body, "工具调用 · 触发")
    evidence = [first.exchange]
    if not first.ok:
        if first.status == 400:
            return anomaly(check, "major", f"携带工具的请求{first.failure.answered()}", evidence=evidence)
        return unknown(check, f"请求未成功（{first.why()}）", evidence=evidence)
    calls = first.of_type("tool_use")
    if not calls:
        return unknown(check, "模型本次未调用工具", evidence=evidence,
                       observed={"reply": first.text[:300], "stop_reason": first.stop_reason})
    call, problem = calls[0], None
    if call.get("name") != name:
        problem = "major", f"工具名由 {name} 变为 {str(call.get('name'))[:60]}"
    elif call.get("input") != {"ticket": ticket}:
        problem = "minor", "工具参数不符：" + json.dumps(call.get("input"), ensure_ascii=False)[:120]
    elif first.stop_reason != "tool_use":
        problem = "minor", f"已调用工具，stop_reason 却为 {first.stop_reason}"

    results = [{"type": "tool_result", "tool_use_id": c.get("id"),
                "content": json.dumps({"ticket": ticket, "status": status})} for c in calls]
    second = ctx.target.messages({**body, "messages": body["messages"] + [
        {"role": "assistant", "content": first.blocks}, {"role": "user", "content": results}]}, "工具调用 · 回传结果")
    evidence.append(second.exchange)
    kw = dict(evidence=evidence, expected={"name": name, "input": {"ticket": ticket}, "answer_contains": status},
              observed={"name": call.get("name"), "input": call.get("input"), "stop_reason": first.stop_reason,
                        "answer": second.text[:300]})
    if second.status == 400:
        return anomaly(check, "major", f"回传工具结果时{second.failure.answered()}", **kw)
    if problem:
        return anomaly(check, problem[0], problem[1], **kw)
    if status in second.text:
        return passed(check, "调用与结果回传均正常", **kw)
    return unknown(check, second.no_answer() or "调用正常，但回答未引用工具结果", **kw)
