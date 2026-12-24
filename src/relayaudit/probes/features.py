"""Documented features people ask for most, one small request each. Not having
one is a gap, not fraud, so these are counted apart from everything else."""

import base64
import re
from collections.abc import Callable, Iterator

from ..material import digits_png, text_pdf
from ..session import TRANSIENT, Reply
from ..verdict import Finding, anomaly, passed, unknown
from . import Context


def run(ctx: Context) -> Iterator[Finding]:
    digits, code = str(ctx.rng.randrange(100_000, 1_000_000)), ctx.token("DOC-", 7)
    yield _try(ctx, "image_base64", "图片输入 · PNG", _file(ctx, "image", "image/png", digits_png(digits),
                                                       "What number is in this picture?"),
               lambda r: (digits in re.sub(r"\D", "", r.text), "正确识别 6 位数字", "请求成功，但回答不含图中数字"))
    yield _try(ctx, "pdf_base64", "PDF 输入 · 1 页", _file(ctx, "document", "application/pdf",
                                                        text_pdf(["Delivery receipt", f"Document number: {code}"]),
                                                        "What is the document number in this file?"),
               lambda r: (code in r.text, "正确读出文件编号", "请求成功，但回答不含文件编号"))
    # The basic version: the newer ones also run code and cost far more.
    yield _try(ctx, "web_search", "联网搜索 · web_search", ctx.body(
        "Please search the web for the opening year of the Sydney Opera House.", max_tokens=2048,
        tools=[{"type": "web_search_20250305", "name": "web_search", "max_uses": 1}]), _searched)


def _file(ctx: Context, kind: str, media_type: str, data: bytes, question: str) -> dict:
    source = {"type": "base64", "media_type": media_type, "data": base64.b64encode(data).decode()}
    return ctx.body([{"type": kind, "source": source}, {"type": "text", "text": question}], max_tokens=2048)


def _searched(reply: Reply) -> tuple[bool | None, str, str]:
    results = [b for b in reply.blocks if b.get("type") == "web_search_tool_result"]
    if any(isinstance(b.get("content"), dict) and "error" in str(b["content"].get("type")) for b in results):
        return None, "", "搜索服务本次返回错误"
    called = any(c.get("name") == "web_search" for c in reply.of_type("tool_use") + reply.of_type("server_tool_use"))
    return (True if results else False if called else None, "返回搜索结果",
            "模型已调用搜索，但未返回结果块" if called else "模型本次未调用搜索")


def _try(ctx: Context, check: str, purpose: str, body: dict,
         judge: Callable[[Reply], tuple[bool | None, str, str]]) -> Finding:
    reply = ctx.target.messages(body, purpose)
    kw = dict(evidence=[reply.exchange], observed={"status": reply.status}, basis="documented")
    if not reply.ok:
        # Limits, a spent balance and outages say nothing about the feature.
        if 400 <= reply.status < 500 and reply.status not in TRANSIENT + (401, 402):
            return anomaly(check, "minor", reply.failure.answered(), **kw)
        return unknown(check, f"请求未成功（{reply.why()}）", **kw)
    works, good, bad = judge(reply)
    if works:
        return passed(check, good, **kw)
    if works is None or check != "web_search" and reply.no_answer():
        return unknown(check, reply.no_answer() or bad, **kw)
    kw["observed"]["reply"] = reply.text[:200]
    return anomaly(check, "minor", bad, **kw)
