"""Assemble a streamed Messages reply into one message dict.

The input comes from the endpoint under test, so nothing about its shape is
trusted: a malformed event becomes an entry in `problems`, never an
exception.
"""

import copy
import gzip
import json
import zlib


def decode(raw: bytes, encoding: str | None) -> bytes:
    encoding = (encoding or "").lower()
    try:
        if encoding == "gzip":
            return gzip.decompress(raw)
        if encoding == "deflate":
            return zlib.decompress(raw)
    except (OSError, EOFError, zlib.error):
        pass
    return raw


def parse_events(text: str) -> tuple[list[dict], list[str]]:
    events, problems = [], []
    for line in text.splitlines():
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if not payload:
            continue
        try:
            event = json.loads(payload)
        except ValueError:
            problems.append(f"不是 JSON 的 data 行：{payload[:40]}")
            continue
        if isinstance(event, dict):
            events.append(event)
        else:
            problems.append("data 行不是 JSON 对象")
    return events, problems


def assemble(events: list[dict]) -> tuple[dict | None, list[str]]:
    """Returns (message, problems). An `error` event yields the error object."""
    message: dict | None = None
    blocks: dict[int, dict] = {}
    partial: dict[int, str] = {}
    opened: set[int] = set()
    stopped: set[int] = set()
    saw_stop = False
    problems: list[str] = []
    for event in events:
        kind = event.get("type")
        index = event.get("index")
        if saw_stop and kind != "ping":
            problems.append(f"message_stop 后仍出现 {kind} 事件")
            saw_stop = False  # report each later event, not one per stream
        if kind == "message_start":
            if message is not None:
                problems.append("出现多个 message_start")
            start = event.get("message")
            message = copy.deepcopy(start) if isinstance(start, dict) else {}
        elif kind == "content_block_start":
            block = event.get("content_block")
            if not isinstance(index, int) or isinstance(index, bool) or not isinstance(block, dict):
                problems.append("content_block_start 缺少 index 或 content_block")
                continue
            if index in stopped:
                problems.append(f"内容块 {index} 停止后重新开启")
            elif index in opened:
                problems.append(f"内容块 {index} 重复 start")
            opened.add(index)
            blocks[index] = copy.deepcopy(block)
            partial[index] = ""
        elif kind == "content_block_delta":
            delta = event.get("delta")
            if not isinstance(index, int) or isinstance(index, bool) or index not in opened:
                problems.append("content_block_delta 没有对应的内容块或合法 index")
                continue
            block = blocks.get(index)
            if block is None or not isinstance(delta, dict):
                problems.append("content_block_delta 缺少内容块或 delta")
                continue
            if index in stopped:
                problems.append(f"内容块 {index} 停止后仍收到 delta")
            for dtype, key in (("text_delta", "text"), ("thinking_delta", "thinking"),
                               ("signature_delta", "signature")):
                if delta.get("type") == dtype:
                    block[key] = str(block.get(key) or "") + str(delta.get(key) or "")
            if delta.get("type") == "citations_delta" and isinstance(delta.get("citation"), dict):
                held = block.get("citations")
                block["citations"] = (held if isinstance(held, list) else []) + [delta["citation"]]
            if delta.get("type") == "input_json_delta":
                partial[index] += str(delta.get("partial_json") or "")
        elif kind == "content_block_stop":
            if not isinstance(index, int) or isinstance(index, bool) or index not in opened:
                problems.append("content_block_stop 没有对应的内容块")
                continue
            if index in stopped:
                problems.append(f"内容块 {index} 重复 stop")
            stopped.add(index)
            if partial.get(index):
                try:
                    blocks[index]["input"] = json.loads(partial[index])
                except ValueError:
                    problems.append("工具参数不是合法 JSON")
        elif kind == "message_delta":
            if message is None:
                problems.append("message_delta 早于 message_start")
                continue
            if isinstance(event.get("delta"), dict):
                message.update(event["delta"])
            if isinstance(event.get("context_management"), dict):
                message["context_management"] = event["context_management"]
            if isinstance(event.get("usage"), dict):
                previous = message.get("usage")
                if isinstance(previous, dict):
                    for name in ("output_tokens", "input_tokens", "cache_creation_input_tokens",
                                 "cache_read_input_tokens"):
                        old = previous.get(name)
                        value = event["usage"].get(name)
                        if isinstance(old, int) and isinstance(value, int) and value < old:
                            problems.append(f"流式 usage.{name} 倒退：{old} → {value}")
                usage = message.get("usage")
                message["usage"] = {**(usage if isinstance(usage, dict) else {}), **event["usage"]}
        elif kind == "message_stop":
            if message is None:
                problems.append("message_stop 早于 message_start")
            if opened - stopped:
                problems.append("message_stop 时仍有内容块未收到 content_block_stop")
            saw_stop = True
        elif kind == "error":
            return {"type": "error", "error": event.get("error")}, problems
    if message is not None:
        message["content"] = [blocks[i] for i in sorted(blocks)]
    return message, problems
