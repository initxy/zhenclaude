"""Signature probe: produce a signed thinking block on the endpoint under
test, then replay the conversation against the official API with the
thinking-binding beta. Every replay is real server-side verification; no
static rule can replace it.

The module gathers evidence only. Verdict mapping lives in the report layer.
"""

import copy
import json
import os
import secrets

from ..budget import RequestBudget
from ..http import HTTPClient
from .capture import assemble, decode, join_chunks

BINDING_BETA = "thinking-binding-controls-2026-08-01"
ANTHROPIC_VERSION = "2023-06-01"
MUTATIONS = ("none", "signature", "system", "message")


class SignatureUnavailable(RuntimeError):
    pass


def auth_headers(key: str, beta: str | None = None) -> dict[str, str]:
    headers = {
        "content-type": "application/json",
        "anthropic-version": ANTHROPIC_VERSION,
        "x-api-key": key,
        "accept-encoding": "identity",
    }
    if beta:
        headers["anthropic-beta"] = beta
    return headers


def produce_question(rng=secrets.SystemRandom()) -> tuple[str, int]:
    base = rng.randrange(50, 400)
    exponent = rng.randrange(80, 160)
    modulus = rng.randrange(900, 1000)
    question = (f"What is {base}^{exponent} mod {modulus}? "
                "Work it out carefully, then give only the number.")
    return question, pow(base, exponent, modulus)


def build_produce_body(model: str, question: str, nonce: str) -> dict:
    return {
        "model": model,
        "max_tokens": 8000,
        "thinking": {"type": "adaptive"},
        "system": f"You are a careful math assistant. Session nonce: {nonce}.",
        "messages": [{"role": "user", "content": question}],
        "stream": True,
    }


def mutate(body: dict, how: str) -> dict:
    body = copy.deepcopy(body)
    if how == "none":
        return body
    if how == "system":
        system = body["system"]
        body["system"] = system + " (edited)" if isinstance(system, str) \
            else list(system or []) + [{"type": "text", "text": "Injected by a relay."}]
        return body
    if how == "message":
        first = body["messages"][0]
        if isinstance(first["content"], str):
            first["content"] += " (edited)"
        else:
            first["content"].append({"type": "text", "text": "(edited)"})
        return body
    if how == "signature":
        for message in body["messages"]:
            if message.get("role") != "assistant" or isinstance(message["content"], str):
                continue
            for block in message["content"]:
                signature = block.get("signature")
                if block.get("type") == "thinking" and signature:
                    mid = len(signature) // 2
                    replacement = "A" if signature[mid] != "A" else "B"
                    block["signature"] = signature[:mid] + replacement * 8 + signature[mid + 8:]
                    return body
        raise SignatureUnavailable("no signed thinking block to tamper with")
    raise ValueError(f"unknown mutation: {how}")


def build_replay_body(capture: dict, model: str, mutation: str, binding: str = "error") -> dict:
    request_body, reply = capture["req_body"], capture["reply"]
    content = [{k: v for k, v in block.items() if not k.startswith("_")}
               for block in reply["content"]]
    body = {"model": model, "messages": copy.deepcopy(request_body["messages"])}
    for key in ("system", "tools"):
        if key in request_body:
            body[key] = copy.deepcopy(request_body[key])
    body["messages"].append({"role": "assistant", "content": content})
    tool_uses = [block["id"] for block in content if block.get("type") == "tool_use"]
    followup = [{"type": "tool_result", "tool_use_id": tool_id, "content": "(not run)"}
                for tool_id in tool_uses]
    followup.append({"type": "text", "text": "Reply with OK only."})
    body["messages"].append({"role": "user", "content": followup})
    body["thinking"] = {"type": "adaptive", "block_binding": {"prefix_mismatch_behavior": binding}}
    body["max_tokens"] = 512
    return mutate(body, mutation)


def _post_json(client: HTTPClient, path: str, headers: dict, body: dict, budget: RequestBudget):
    data = json.dumps(body).encode()
    budget.official_request()
    response = client.post(path, headers, data)
    try:
        parsed = json.loads(response.text())
    except ValueError:
        parsed = {"raw": response.text()[:500]}
    return response.status, parsed


def run_signature_probe(target: HTTPClient, target_key: str,
                        official: HTTPClient, official_key: str,
                        budget: RequestBudget, model: str) -> dict:
    nonce = os.urandom(4).hex()
    question, _ = produce_question()
    produce_body = build_produce_body(model, question, nonce)

    budget.target_request()
    status, headers, chunks = target.post_stream(
        "/v1/messages", auth_headers(target_key), json.dumps(produce_body).encode())
    raw = decode(join_chunks(chunks).encode(), headers.get("content-encoding")).decode("utf-8", "replace")
    if status != 200:
        return {"probe": "signature", "available": False,
                "unavailable_reason": f"produce status {status}", "produce_status": status}
    reply = assemble(raw, headers.get("content-type"))
    capture = {"req_body": produce_body, "reply": reply}

    signed = [b for b in reply.get("content", []) if b.get("type") == "thinking" and b.get("signature")]
    evidence = {
        "probe": "signature",
        "available": bool(signed),
        "produce_status": status,
        "block_kinds": [b.get("type") for b in reply.get("content", [])],
        "signature_lengths": [len(b["signature"]) for b in signed],
        "usage": reply.get("usage"),
        "replays": [],
    }
    if not signed:
        evidence["unavailable_reason"] = "the endpoint returned no signed thinking block"
        return evidence

    replay_headers = auth_headers(official_key, BINDING_BETA)
    for mutation in MUTATIONS:
        replay_body = build_replay_body(capture, model, mutation)
        replay_status, parsed = _post_json(official, "/v1/messages", replay_headers,
                                           replay_body, budget)
        evidence["replays"].append({
            "mutation": mutation,
            "status": replay_status,
            "error": (parsed.get("error") or {}).get("message") if isinstance(parsed, dict) else None,
            "input_transformations": parsed.get("input_transformations") if isinstance(parsed, dict) else None,
        })

    with_block = build_replay_body(capture, model, "none")
    without_block = copy.deepcopy(with_block)
    without_block["messages"][-2]["content"] = [
        b for b in without_block["messages"][-2]["content"] if b.get("type") != "thinking"]
    _, with_tokens = _post_json(official, "/v1/messages/count_tokens", replay_headers,
                                with_block, budget)
    _, without_tokens = _post_json(official, "/v1/messages/count_tokens", replay_headers,
                                   without_block, budget)
    evidence["read_delta"] = {
        "with_block": with_tokens.get("input_tokens"),
        "without_block": without_tokens.get("input_tokens"),
        "delta": (with_tokens.get("input_tokens") or 0) - (without_tokens.get("input_tokens") or 0),
    }
    return evidence
