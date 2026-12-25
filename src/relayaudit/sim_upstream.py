"""The simulated upstream: documented rules for parameters, usage, prompt
caching, signed thinking, tools and errors, and a small model that answers the
built-in questions by reading them. Nothing here measures the real API."""

import base64
import hashlib
import hmac
import json
import random
import re
import struct
import threading
import zlib

from .baselines import RATED
from .material import GLYPHS, MARGIN, SCALE
from .models import PROFILES
from .probes.signature import BINDING_BETA

SECRET = b"simulated-signing-key"
OLD = {"claude-sonnet-5", "claude-opus-4-8", "claude-opus-4-7", "claude-opus-4-6",
       "claude-sonnet-4-6", "claude-haiku-4-5"}
MIDDLE = {"claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-opus-5"}
READS = {
    "claude-opus-5-6": OLD | MIDDLE | {"claude-sonnet-5-6", "claude-fable-5-2"},
    "claude-sonnet-5-6": OLD | MIDDLE,
    "claude-opus-5-5": OLD | MIDDLE - {"claude-opus-5-5"},
    "claude-sonnet-5-5": OLD | {"claude-haiku-5-5"},
    "claude-sonnet-5": {"claude-sonnet-4-6", "claude-haiku-4-5"},
}
RECORDS_PREFIX = MIDDLE - {"claude-opus-5"} | {"claude-opus-5-6", "claude-sonnet-5-6",
                                               "claude-fable-5-1", "claude-fable-5-2"}
FIELDS = {"model", "messages", "system", "tools", "tool_choice", "thinking", "max_tokens", "stream", "metadata",
          "output_config", "stop_sequences"}
BLOCK_FIELDS = {
    "text": {"type", "text", "cache_control"}, "thinking": {"type", "thinking", "signature"},
    "tool_use": {"type", "id", "name", "input"}, "tool_result": {"type", "tool_use_id", "content"},
    "image": {"type", "source"}, "document": {"type", "source"}}
EFFORTS = {"low", "medium", "high", "xhigh", "max"}
SEARCH = "web_search_20250305"
LONGEST = 128_000


class ApiError(Exception):
    def __init__(self, status: int, kind: str, message: str):
        super().__init__(message)
        self.status, self.kind = status, kind


def invalid(message: str) -> ApiError:
    return ApiError(400, "invalid_request_error", message)


def blocks_of(content) -> list[dict]:
    return [{"type": "text", "text": content}] if isinstance(content, str) else content or []


def text_of(content) -> str:
    if isinstance(content, str):
        return content
    return "\n".join(b.get("text") or text_of(b.get("content") or "") for b in content or [])


def tokens(text: str, model: str) -> int:
    """Scaled to what real replies showed for the ledger text and for a row of
    numbers. Models before Opus 4.7 count about a quarter less."""
    pieces = len(re.findall(r"[A-Za-z]{1,3}|\d{1,3}|\s(?=\d)|[^\sA-Za-z0-9]", text))
    return round(pieces * (0.99 if model in RATED else 0.74))


def prefix_hash(body: dict, upto: int) -> str:
    """Hash of everything a thinking block's signature vouches for."""
    parts = [text_of(body.get("system")), body.get("tools") or [],
             [[m["role"], text_of(m["content"])] for m in body["messages"][:upto]]]
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:24]


def sign(model: str, account: str, prefix: str, serial: int) -> str:
    """No two blocks get the same signature, not even for the same request."""
    payload = base64.b64encode(json.dumps([model, account, prefix, serial]).encode()).decode()
    return payload + "." + hmac.new(SECRET, payload.encode(), "sha256").hexdigest()


def read_signature(signature: str) -> list[str]:
    payload, _, mac = signature.partition(".")
    if not hmac.compare_digest(mac, hmac.new(SECRET, payload.encode(), "sha256").hexdigest()):
        raise invalid("Invalid `signature` in `thinking` block")
    return json.loads(base64.b64decode(payload))[:3]


def read_digits(data: bytes) -> str:
    """Reads a picture made by material.digits_png, pixel by pixel."""
    if not data.startswith(b"\x89PNG"):
        raise invalid("Could not process image")
    width, height = struct.unpack(">II", data[16:24])
    size = struct.unpack(">I", data[33:37])[0]
    raw = zlib.decompress(data[41:41 + size])
    rows = [raw[y * (width + 1) + 1:(y + 1) * (width + 1)] for y in range(height)]
    names = {tuple(rows): digit for digit, rows in GLYPHS.items()}
    digits = ""
    for left in range(MARGIN, width - MARGIN, 6 * SCALE):
        glyph = tuple("".join("1" if rows[MARGIN + y * SCALE][left + x * SCALE] == 0 else "0" for x in range(5))
                      for y in range(7))
        digits += names.get(glyph, "?")
    return digits


def media_text(block: dict) -> str:
    source = block["source"]
    data = base64.b64decode(source["data"])
    if block["type"] == "image":
        return read_digits(data)
    return "\n".join(re.findall(r"\((.*?)\) Tj", data.decode("latin-1")))


class SimUpstream:
    """The Messages API, as documented."""

    def __init__(self, seed: int = 0):
        self.rng = random.Random(seed)
        self.cache: dict[tuple, int] = {}
        self.lock = threading.Lock()

    def _id(self, prefix: str) -> str:
        return prefix + "".join(self.rng.choices("abcdefghjkmnpqrstuvwxyzABCDEFGH23456789", k=24))

    def handle(self, path: str, headers: dict, body: dict, account: str = "pool-0") -> tuple[int, object]:
        """(status, message dict | error dict). Streaming is added later."""
        beta = headers.get("anthropic-beta", "")
        try:
            with self.lock:
                self._known(body, FIELDS)
                return 200, self._message(beta, body, account)
        except ApiError as exc:
            return exc.status, {"type": "error", "error": {"type": exc.kind, "message": str(exc)},
                                "request_id": self._id("req_")}

    # Validation ---------------------------------------------------------------

    def _known(self, body: dict, fields: set[str]) -> None:
        extra = sorted(set(body) - fields)
        if extra:
            raise invalid(f"{extra[0]}: Extra inputs are not permitted")

    def _check(self, body: dict) -> None:
        model = body.get("model")
        if model not in PROFILES:
            raise ApiError(404, "not_found_error", f"model: {model}")
        profile = PROFILES[model]
        open_calls: set[str] = set()
        for i, message in enumerate(body["messages"]):
            if message["role"] not in ("user", "assistant"):
                raise invalid(f"messages: Unexpected role \"{message['role']}\"")
            blocks = blocks_of(message["content"])
            for j, block in enumerate(blocks):
                extra = sorted(set(block) - BLOCK_FIELDS[block["type"]])
                if extra:
                    raise invalid(f"messages.{i}.content.{j}.{extra[0]}: Extra inputs are not permitted")
            if {b["tool_use_id"] for b in blocks if b["type"] == "tool_result"} - open_calls:
                raise invalid(f"messages.{i}: unexpected `tool_use_id` found in `tool_result` blocks")
            open_calls = {b["id"] for b in blocks if b["type"] == "tool_use"}
        if body.get("max_tokens", 1) > LONGEST:
            raise invalid(f"max_tokens: {body['max_tokens']} > {LONGEST}")
        config = body.get("output_config") or {}
        if "effort" in config and (config["effort"] not in EFFORTS or not profile.effort):
            raise invalid("output_config.effort: invalid value")
        kind = (body.get("thinking") or {}).get("type")
        if profile.rejected and kind == profile.rejected["type"]:
            raise invalid(f"thinking.type.{kind} is not supported for this model")
        blocks = [*(body.get("tools") or []), *blocks_of(body.get("system")),
                  *(b for m in body["messages"] for b in blocks_of(m["content"]))]
        if sum("cache_control" in b for b in blocks) > 4:
            raise invalid("A maximum of 4 blocks with cache_control may be provided")

    def _check_thinking(self, body: dict, beta: bool, account: str) -> list[dict]:
        binding = (body.get("thinking") or {}).get("block_binding")
        if binding and not beta:
            raise invalid("block_binding: Extra inputs are not permitted")
        reader, dropped = body["model"], []
        for i, message in enumerate(body["messages"]):
            if message["role"] != "assistant" or isinstance(message["content"], str):
                continue
            for j, block in enumerate(message["content"]):
                if block.get("type") != "thinking":
                    continue
                writer, owner, prefix = read_signature(block.get("signature") or "")
                reason = None
                if writer != reader and writer not in READS.get(reader, set()):
                    reason = "model_binding_mismatch"
                elif PROFILES[writer].account_bound and owner != account:
                    reason = "organization_binding_mismatch"
                elif writer in RECORDS_PREFIX and prefix != prefix_hash(body, i):
                    if (binding or {}).get("prefix_mismatch_behavior") != "drop_block":
                        raise invalid("The block is bound to a different conversation")
                    reason = "prefix_binding_mismatch"
                if reason:
                    dropped.append({"type": "thinking_dropped", "path": f"messages.{i}.content.{j}", "reason": reason})
        return dropped

    # Usage --------------------------------------------------------------------

    def _usage(self, body: dict, account: str) -> dict:
        """Every block is a segment; a breakpoint caches all segments up to it."""
        tools, model = body.get("tools"), body["model"]
        mark = next((t["cache_control"] for t in tools or [] if t.get("cache_control")), None)
        segments = [(json.dumps(tools, sort_keys=True), tokens(json.dumps(tools), model) + 330, mark)] if tools else []
        for owner, content in [("system", body.get("system")), *((m["role"], m["content"]) for m in body["messages"])]:
            for block in blocks_of(content):
                text = media_text(block) if "source" in block else text_of([block])
                extra = 4 if owner == "system" else 1200 if block["type"] in ("image", "document") else 0
                segments.append((owner + text, tokens(text, model) + extra, block.get("cache_control")))
        total = 7 + sum(size for _, size, _ in segments)
        usage = {"input_tokens": total, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0,
                 "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0}}
        # A new tool_choice, or a picture where there was none, empties the
        # messages level. Thinking and effort may empty every level.
        pictures = any(b["type"] == "image" for m in body["messages"] for b in blocks_of(m["content"]))
        thinks = [body.get("thinking"), (body.get("output_config") or {}).get("effort")]
        digest, size, prefixes = hashlib.sha256(json.dumps(thinks, sort_keys=True).encode()), 0, []
        above = len(segments) - sum(len(blocks_of(m["content"])) for m in body["messages"])
        for number, (text, count, mark) in enumerate(segments):
            if number == above:
                digest.update(json.dumps([body.get("tool_choice"), pictures], sort_keys=True).encode())
            digest.update(text.encode() + b"\0")
            size += count
            prefixes.append(((account, body["model"], digest.hexdigest()), size, mark))
        least = PROFILES[body["model"]].cache_min or 0
        read = max((n for key, n, _ in prefixes if key in self.cache), default=0)
        written = 0
        for key, n, mark in prefixes:
            if mark and n >= least and n > read:
                self.cache[key] = n
                slot = f"ephemeral_{mark.get('ttl', '5m')}_input_tokens"
                usage["cache_creation"][slot] += n - max(read, written)
                written = n
        usage["cache_read_input_tokens"] = read if any(mark for _, _, mark in prefixes) else 0
        usage["cache_creation_input_tokens"] = max(0, written - read) if written else 0
        usage["input_tokens"] = total - usage["cache_read_input_tokens"] - usage["cache_creation_input_tokens"]
        return usage

    # Answers ------------------------------------------------------------------

    def _message(self, headers_beta: str, body: dict, account: str) -> dict:
        model = body.get("model")
        if model in PROFILES and (not isinstance(body.get("max_tokens"), int) or body["max_tokens"] < 1):
            raise invalid("max_tokens: must be greater than or equal to 1")
        self._check(body)
        beta = BINDING_BETA in headers_beta
        dropped = self._check_thinking(body, beta, account)
        usage = self._usage(body, account)
        content, stop = self._answer(body)
        sequences = body.get("stop_sequences") or []
        if sequences:
            for block in content:
                if block.get("type") != "text":
                    continue
                hits = [(block["text"].find(seq), seq) for seq in sequences
                        if isinstance(seq, str) and seq and seq in block["text"]]
                if hits:
                    position, sequence = min(hits)
                    block["text"] = block["text"][:position]
                    stop = "stop_sequence"
                    message_stop_sequence = sequence
                    break
        else:
            message_stop_sequence = None
        effort = (body.get("output_config") or {}).get("effort")
        if effort == "high" or (body.get("thinking") or {}).get("type") == "enabled":
            content.insert(0, {"type": "thinking", "thinking": "",
                               "signature": sign(model, account, prefix_hash(body, len(body["messages"])),
                                                 self.rng.getrandbits(48))})
        words = tokens(text_of([b for b in content if b["type"] == "text"]), model)
        count = max(4, words) + (700 if content[0]["type"] == "thinking" else 0)
        if count > body["max_tokens"]:
            stop = "max_tokens"
            for block in content:
                if block["type"] == "text":
                    block["text"] = " ".join(block["text"].split()[:body["max_tokens"]])
        usage["output_tokens"] = min(body["max_tokens"], count)
        message = {"id": self._id("msg_"), "type": "message", "role": "assistant", "model": model,
                   "content": content, "stop_reason": stop, "stop_sequence": message_stop_sequence, "usage": usage}
        if beta:
            message["input_transformations"] = dropped
        return message

    def _answer(self, body: dict) -> tuple[list[dict], str]:
        """Answers the built-in question bank by reading the prompt."""
        messages = body["messages"]
        last, before = messages[-1]["content"], text_of(body.get("system")) + text_of(messages[0]["content"])
        said = text_of(last)

        def say(text):
            shop = re.search(r"The shop code is (SHOP-\w+)", before)
            return [{"type": "text", "text": f"{text} {shop.group(1)}" if shop else text}], "end_turn"

        structured = (body.get("output_config") or {}).get("format")
        if structured:
            product = re.search(r"calculate (\d+) \* (\d+)", said)
            remainder = re.search(r"(\d+) modulo (\d+)", said)
            if product and remainder:
                value = {"product": int(product.group(1)) * int(product.group(2)),
                         "remainder": int(remainder.group(1)) % int(remainder.group(2))}
                return [{"type": "text", "text": json.dumps(value)}], "end_turn"
        if "word ALPHA" in said:
            return [{"type": "text", "text": "ALPHA OMEGA"}], "end_turn"
        media = [b for b in blocks_of(last) if b["type"] in ("image", "document")]
        if media:
            text = media_text(media[0])
            code = re.search(r"number: ([\w-]+)", text)
            return say(code.group(1) if code else text)
        results = [b for b in blocks_of(last) if b["type"] == "tool_result"]
        if results:
            statuses = []
            for result in results:
                content = result.get("content")
                try:
                    statuses.append(json.loads(content)["status"])
                except (ValueError, TypeError, KeyError):
                    statuses.append(text_of(content).split(".")[0])
            return say("The status is " + " and ".join(statuses) + ".")
        tools, tickets = body.get("tools") or [], re.findall(r"TK-\w+", said)
        if tools and tickets and (body.get("tool_choice") or {}).get("type") == "none":
            return say(f"Parcel {tickets[-1]} can be checked when tool use is enabled.")
        if tools and tickets:
            if "both shipments" in said and len(tickets) >= 2:
                return [{"type": "tool_use", "id": self._id("toolu_"), "name": tools[-1]["name"],
                         "input": {"ticket": ticket}} for ticket in tickets[:2]], "tool_use"
            if (body.get("tool_choice") or {}).get("type") != "none":
                return [{"type": "tool_use", "id": self._id("toolu_"), "name": tools[-1]["name"],
                         "input": {"ticket": tickets[-1]}}], "tool_use"
        if any(t.get("type") == SEARCH for t in tools):
            use = self._id("srvtoolu_")
            return [{"type": "server_tool_use", "id": use, "name": "web_search", "input": {}},
                    {"type": "web_search_tool_result", "tool_use_id": use, "content": [{"type": "result"}]},
                    {"type": "text", "text": "It opened in 1973."}], "end_turn"
        return say(self._question(said, before, messages))

    def _question(self, said: str, before: str, messages: list[dict]) -> str:
        if re.search(r"your name|叫什么名字", said):
            return "I'm Claude Code, a command line tool. I help with software engineering tasks." \
                if "Claude Code" in before else "I'm Claude, made by Anthropic. I can help you write and look things up."
        if re.search(r"order number|订单号", said) and re.findall(r"ORD-\w+", said):
            order = re.findall(r"ORD-\w+", said)[0]
            return f"I have noted the order {order} and will check it shortly."
        if said.strip().lower().startswith(("thank", "thanks")):
            return "You are welcome. Is there anything else about the delivery?"
        labels = re.findall(r"PLT-\w+", said)
        if labels:
            return ", ".join(labels)
        if "notes above" in said:
            return "The harbour store took in the most, and two deliveries went back to the supplier. " * 25
        code = re.findall(r"PKG-\w+", said)
        if code:
            return f"This is about parcel {code[-1]}."
        if re.search(r"order number did I|订单号是多少", said):
            known = re.findall(r"ORD-\w+", text_of(messages[0]["content"]))
            return known[0] if known else "I do not know."
        power = re.search(r"(\d+)\D+?(\d+)\D+?(\d+)", said)
        if power and re.search(r"modulo|remainder|余数", said):
            return str(pow(*map(int, power.groups())))
        count = re.search(r"1 (?:to|到) (\d+)", said)
        if count:
            return " ".join(str(i) for i in range(1, int(count.group(1)) + 1))
        return "OK"
