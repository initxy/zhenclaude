"""Shared helpers for probes that talk to the endpoint under test."""

import json

from ..budget import RequestBudget
from ..http import HTTPClient
from .capture import assemble, decode, join_chunks

ANTHROPIC_VERSION = "2023-06-01"
CLAUDE_CLI_UA = "claude-cli/2.1.341 (external, sdk-cli)"


def target_headers(key: str, user_agent: str | None = None,
                   beta: str | None = None) -> dict[str, str]:
    headers = {
        "content-type": "application/json",
        "anthropic-version": ANTHROPIC_VERSION,
        "x-api-key": key,
        "accept-encoding": "identity",
    }
    if user_agent:
        headers["user-agent"] = user_agent
    if beta:
        headers["anthropic-beta"] = beta
    return headers


def total_input(usage: dict) -> int:
    return int(usage.get("input_tokens", 0) or 0) \
        + int(usage.get("cache_creation_input_tokens", 0) or 0) \
        + int(usage.get("cache_read_input_tokens", 0) or 0)


def call_messages(client: HTTPClient, key: str, body: dict, budget: RequestBudget,
                  user_agent: str | None = None, beta: str | None = None) -> dict:
    """One streamed target call, counted against the target budget.

    Returns the assembled message plus the response headers; an HTTP error
    comes back as a message-shaped error record so callers turn it into an
    UNKNOWN finding instead of crashing the run.
    """
    budget.target_request()
    status, headers, chunks = client.post_stream(
        "/v1/messages", target_headers(key, user_agent, beta), json.dumps(body).encode())
    raw = decode(join_chunks(chunks).encode(), headers.get("content-encoding")).decode("utf-8", "replace")
    if status != 200:
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = {"raw": raw[:300]}
        return {"_http_status": status, "_error": True, **parsed}
    message = assemble(raw, headers.get("content-type"))
    message["_http_status"] = status
    message["_response_headers"] = headers
    return message


def minimal_body(model: str, *, max_tokens: int = 16, stream: bool = True,
                 system=None, tools=None) -> dict:
    body = {
        "model": model,
        "max_tokens": max_tokens,
        "stream": stream,
        "messages": [{"role": "user", "content": "hi"}],
    }
    if system is not None:
        body["system"] = system
    if tools is not None:
        body["tools"] = tools
    return body


def is_error(message: dict) -> bool:
    return bool(message.get("_error")) or message.get("type") == "error"


def text_blocks(message: dict) -> str:
    parts = []
    for block in message.get("content", []):
        if block.get("type") == "text":
            parts.append(block.get("text", ""))
    return "\n".join(parts)
