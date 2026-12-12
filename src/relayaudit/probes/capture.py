"""Assemble a streamed Anthropic SSE response into one message dict.

Pure function, identical events in, one message out; a non-stream JSON body
passes through.
"""

import copy
import gzip
import json
import zlib


def decode(raw: bytes, encoding: str | None) -> bytes:
    encoding = (encoding or "").lower()
    if encoding == "gzip":
        return gzip.decompress(raw)
    if encoding == "deflate":
        return zlib.decompress(raw)
    return raw


def assemble(text: str, content_type: str | None) -> dict:
    if "event-stream" not in (content_type or ""):
        return json.loads(text)
    msg = None
    blocks: dict[int, dict] = {}
    partial: dict[int, str] = {}
    for line in text.splitlines():
        if not line.startswith("data:"):
            continue
        event = json.loads(line[5:].strip())
        kind = event.get("type")
        if kind == "message_start":
            msg = event["message"]
        elif kind == "content_block_start":
            blocks[event["index"]] = copy.deepcopy(event["content_block"])
            partial[event["index"]] = ""
        elif kind == "content_block_delta":
            block, delta = blocks[event["index"]], event["delta"]
            dtype = delta.get("type")
            if dtype == "text_delta":
                block["text"] = block.get("text", "") + delta["text"]
            elif dtype == "thinking_delta":
                block["thinking"] = block.get("thinking", "") + delta["thinking"]
            elif dtype == "signature_delta":
                block["signature"] = block.get("signature", "") + delta["signature"]
            elif dtype == "input_json_delta":
                partial[event["index"]] += delta["partial_json"]
            else:
                block.setdefault("_unknown_deltas", []).append(delta)
        elif kind == "content_block_stop":
            if partial.get(event["index"]):
                blocks[event["index"]]["input"] = json.loads(partial[event["index"]])
        elif kind == "message_delta":
            msg.update(event.get("delta", {}))
            if "usage" in event:
                msg.setdefault("usage", {}).update(event["usage"])
        elif kind == "error":
            return {"type": "error", "error": event.get("error")}
    msg["content"] = [blocks[i] for i in sorted(blocks)]
    return msg


def join_chunks(chunks) -> str:
    return b"".join(chunks).decode("utf-8", "replace")
