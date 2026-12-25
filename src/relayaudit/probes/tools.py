"""One tool round trip in the shape a coding agent sends it: system blocks,
several tools, a cached prefix, a session id and thinking in one request."""

import json
from collections.abc import Iterator

from ..verdict import Finding, anomaly, passed, unknown
from . import Context


def run(ctx: Context) -> Iterator[Finding]:
    yield _round_trip(ctx)
    yield _parallel(ctx)
    yield _choice_none(ctx)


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
    # With exactly one offered tool, a call to another name cannot be an
    # ordinary choice between alternatives: it names a tool we never sent.
    body["tools"] = [tool for tool in body["tools"] if tool["name"] == name]
    first = ctx.target.messages(body, "工具调用 · 触发")
    evidence = [first.exchange]
    if not first.ok:
        if first.status == 400:
            return anomaly(check, "major", f"携带工具的请求{first.failure.answered()}", evidence=evidence)
        return unknown(check, f"请求未成功（{first.why()}）", evidence=evidence)
    calls = first.of_type("tool_use")
    if len(calls) != 1:
        return unknown(check, f"模型本次返回 {len(calls)} 个工具调用，无法核验单工具往返", evidence=evidence,
                       observed={"reply": first.text[:300], "stop_reason": first.stop_reason})
    call = calls[0]
    if call.get("name") != name:
        return anomaly(check, "major", f"返回了请求中未提供的工具名 {str(call.get('name'))[:60]}",
                       evidence=evidence, observed={"offered": [name], "actual": call.get("name")})
    if call.get("input") != {"ticket": ticket}:
        return unknown(check, "模型生成的工具参数与问题不一致，不能据此判断中转改写",
                       evidence=evidence, observed={"expected": {"ticket": ticket}, "input": call.get("input")})
    problem = None
    if first.stop_reason != "tool_use":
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


def _parallel(ctx: Context) -> Finding:
    """Two independent calls in one streamed assistant turn, followed by all
    tool_result blocks in one user turn."""
    check = "parallel_tools"
    name = ctx.token("lookup_", 5).lower()
    tickets = [ctx.token("TK-", 8), ctx.token("TK-", 8)]
    statuses = [ctx.token("STATE-", 8), ctx.token("STATE-", 8)]
    body = _request(ctx, name, tickets[0])
    question = (f"Look up both shipments {tickets[0]} and {tickets[1]}. Make two independent tool calls, "
                "one for each tracking number.")
    body["messages"][0]["content"] = question
    first = ctx.target.messages(body, "并行工具 · 流式触发两个调用")
    evidence = [first.exchange]
    if not first.ok:
        return unknown(check, f"请求未成功（{first.why()}）", evidence=evidence)
    calls = first.of_type("tool_use")
    kw = dict(evidence=evidence, basis="documented", expected={"calls": 2, "one_result_turn": True},
              observed={"calls": len(calls), "names": [c.get("name") for c in calls],
                        "inputs": [c.get("input") for c in calls], "stop_reason": first.stop_reason})
    if len(calls) != 2:
        return unknown(check, f"模型本次返回 {len(calls)} 个工具调用，无法核验并行调用", **kw)
    ids = [c.get("id") for c in calls]
    if not all(isinstance(call_id, str) and call_id for call_id in ids) or len(set(ids)) != 2:
        return anomaly(check, "minor", "多个工具块的 id 缺失或重复，无法完整回传结果", **kw)
    offered = {tool["name"] for tool in body.get("tools", [])}
    if any(call.get("name") not in offered for call in calls):
        return anomaly(check, "minor", "并行响应包含请求中未提供的工具名", **kw)
    if any(c.get("name") != name for c in calls) \
            or {json.dumps(c.get("input"), sort_keys=True) for c in calls} != \
            {json.dumps({"ticket": ticket}, sort_keys=True) for ticket in tickets}:
        return unknown(check, "模型选择的工具或参数与两个查询不一致，无法核验并行转发", **kw)
    by_ticket = dict(zip(tickets, statuses))
    results = [{"type": "tool_result", "tool_use_id": call["id"],
                "content": json.dumps({"ticket": call["input"]["ticket"],
                                       "status": by_ticket[call["input"]["ticket"]]})}
               for call in calls]
    second = ctx.target.messages({**body, "messages": body["messages"] + [
        {"role": "assistant", "content": first.blocks}, {"role": "user", "content": results}]},
        "并行工具 · 单轮回传两个结果")
    evidence.append(second.exchange)
    kw["evidence"] = evidence
    if second.status == 400:
        return anomaly(check, "major", f"同一用户消息回传两个工具结果时{second.failure.answered()}", **kw)
    if not second.ok:
        return unknown(check, f"工具结果回传未成功（{second.why()}）", **kw)
    missing = [status for status in statuses if status not in second.text]
    if missing:
        return unknown(check, second.no_answer() or "两个工具调用已完成，最终回答未引用全部结果", **kw)
    return passed(check, "同一流式回合返回两个调用，两个结果在一轮内回传成功", **kw)


def _choice_none(ctx: Context) -> Finding:
    check = "tool_choice_none"
    name = ctx.token("lookup_", 5).lower()
    ticket = ctx.token("TK-", 8)
    body = {**_request(ctx, name, ticket), "tool_choice": {"type": "none"}}
    reply = ctx.target.messages(body, "工具选择 · none")
    kw = dict(evidence=[reply.exchange], basis="documented", expected={"tool_use": 0, "status": 200},
              observed={"status": reply.status, "tool_use": len(reply.of_type("tool_use"))})
    if reply.status == 400:
        return anomaly(check, "minor", f"tool_choice=none 被拒绝：{reply.failure.answered()}", **kw)
    if not reply.ok:
        return unknown(check, f"请求未成功（{reply.why()}）", **kw)
    if reply.of_type("tool_use"):
        return anomaly(check, "minor", "已设置 tool_choice=none，响应仍包含工具调用", **kw)
    blocked = reply.no_answer()
    if blocked or reply.stop_reason in ("max_tokens", "pause_turn"):
        return unknown(check, blocked or f"输出未正常完成（stop_reason={reply.stop_reason}），无法验证禁用工具", **kw)
    return passed(check, "tool_choice=none 生效，未调用工具", **kw)
