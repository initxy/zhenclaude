"""The evidence log: every request and response of a run, redacted and
capped, each under an id that findings refer to."""

import hashlib
import json

MAX_TEXT = 6000
KEEP_HEADERS = ("content-type", "content-encoding", "server", "via", "request-id", "x-request-id",
                "retry-after", "location", "cf-ray", "anthropic-organization-id")
KEEP_PREFIXES = ("anthropic-ratelimit-", "x-new-api", "x-oneapi", "new-api", "x-veloera",
                 "x-litellm", "x-amzn", "x-goog", "anthropic-thinking-")
HASHED_HEADERS = ("anthropic-organization-id",)
SECRET_HEADERS = ("x-api-key", "authorization")


def clip(text: str, limit: int = MAX_TEXT) -> str:
    if len(text) <= limit:
        return text
    head, tail = limit * 2 // 3, limit // 3
    return f"{text[:head]}\n…［省略 {len(text) - head - tail} 个字符］…\n{text[-tail:]}"


def clip_json(value):
    """Shorten long strings inside a request body, keeping its structure."""
    if isinstance(value, str):
        return clip(value, 1500)
    if isinstance(value, dict):
        return {k: clip_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [clip_json(v) for v in value]
    return value


def digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def evidence_headers(headers: dict[str, str]) -> dict[str, str]:
    kept = {}
    for name, value in headers.items():
        if name in KEEP_HEADERS or name.startswith(KEEP_PREFIXES):
            kept[name] = digest(value) if name in HASHED_HEADERS else clip(value, 300)
    return kept


class Transcript:
    def __init__(self):
        self.exchanges: list[dict] = []

    def add(self, *, side: str, purpose: str, path: str, headers: dict, body: dict,
            response=None, text: str = "", error: str | None = None) -> str:
        raw_body = json.dumps(body, ensure_ascii=False)
        request_headers = {k: ("[redacted]" if k.lower() in SECRET_HEADERS else v)
                           for k, v in headers.items()}
        entry = {
            "side": side,
            "purpose": purpose,
            "request": {"method": "POST", "path": path, "headers": request_headers,
                        "body": clip_json(body), "sha256": digest(raw_body)},
            "response": None,
            "error": error,
        }
        if response is not None:
            entry["response"] = {
                "status": response.status, "headers": evidence_headers(response.headers),
                "body": clip(text), "size": len(response.body), "truncated": response.truncated,
                "ttfb_ms": response.ttfb_ms, "total_ms": response.total_ms,
            }
        prefix = "T" if side == "target" else "O"
        count = sum(1 for e in self.exchanges if e["side"] == side) + 1
        entry = {"id": f"{prefix}{count:02d}", **entry}
        self.exchanges.append(entry)
        return entry["id"]
