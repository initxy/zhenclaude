"""Optional official count_tokens reference.

This is deliberately separate from the relay connection: the official key is
never sent to the relay, and relay requests are never replayed in bulk. Only
up to two already-sent, uncached plain-text requests are counted. No retry is
performed and no official response body is copied into the report.
"""

import json
from urllib.parse import urlsplit

from .config import Config
from .http import HTTPClient, proxy_for
from .session import Reply

OFFICIAL = "https://api.anthropic.com"
PATH = "/v1/messages/count_tokens"


def _count_body(body: dict) -> dict:
    # Counting is stateless and does not generate output. Keep the fields that
    # determine tokenization; transport and output limits are irrelevant.
    allowed = ("model", "messages", "system", "tools", "tool_choice", "thinking")
    return {key: body[key] for key in allowed if key in body}


def _eligible(ctx, sent: list[tuple[dict, Reply]]) -> list[tuple[dict, object]]:
    counted = {reply.exchange for _, _, reply in ctx.shared.get("counted", ())}
    selected = []
    for body, reply in sent:
        if reply.exchange not in counted or not reply.ok:
            continue
        encoded = json.dumps(body, ensure_ascii=False)
        if "cache_control" in encoded or body.get("tools"):
            continue
        selected.append((body, reply.exchange))
    return selected[:2]


def client_for(cfg: Config):
    return HTTPClient(OFFICIAL, proxy=proxy_for(urlsplit(OFFICIAL).hostname or ""),
                      timeout=cfg.timeout, max_bytes=1024 * 1024, block_private=cfg.block_private)


def count_one(cfg: Config, client, body: dict) -> tuple[int | None, str | None]:
    headers = {"content-type": "application/json", "accept": "application/json",
               "anthropic-version": "2023-06-01", "x-api-key": cfg.official_key,
               "user-agent": "relay-audit/official-count"}
    try:
        response = client.post(PATH, headers, json.dumps(_count_body(body), ensure_ascii=False).encode(),
                               max_seconds=min(cfg.timeout, 60))
        if response.status != 200:
            return None, f"官方 count_tokens 返回 HTTP {response.status}"
        payload = json.loads(response.body.decode("utf-8", "replace"))
        count = payload.get("input_tokens") if isinstance(payload, dict) else None
        if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
            return None, "官方 count_tokens 响应缺少 input_tokens"
        return count, None
    except (OSError, ValueError) as exc:
        return None, f"官方 count_tokens 请求失败（{type(exc).__name__}）"


def official_counts(cfg: Config, ctx, sent, *, client=None) -> dict:
    result = ctx.shared.get("official_reference") or {}
    result.update({"enabled": True, "endpoint": OFFICIAL + PATH, "counts": [], "error": None})
    result.setdefault("families", [])
    if not cfg.official_key:
        result["enabled"] = False
        return result
    candidates = _eligible(ctx, sent)
    if not candidates:
        result["error"] = "没有可用于官方计数对照的纯文本请求"
        return result
    if client is None:
        client = ctx.shared.get("official_client") or client_for(cfg)
    for body, exchange in candidates:
        count, error = count_one(cfg, client, body)
        if error:
            result["error"] = error
            break
        result["counts"].append({"evidence": exchange, "input_tokens": count})
    return result
