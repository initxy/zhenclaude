"""Documented features people ask for most, one small request each. Not having
one is a gap, not fraud, so these are counted apart from everything else."""

import base64
import re
from collections.abc import Iterator

from ..material import digits_png, text_pdf
from ..session import Reply
from ..verdict import Finding
from . import Context
from .attempt import Attempt, Outcome, attempt_one, no, unsure, yes


def run(ctx: Context) -> Iterator[Finding]:
    for attempt in (_picture(ctx), _pdf(ctx), _search(ctx)):
        yield attempt_one(ctx, attempt)


def _file(ctx: Context, kind: str, media_type: str, data: bytes, question: str) -> dict:
    source = {"type": "base64", "media_type": media_type, "data": base64.b64encode(data).decode()}
    return ctx.body([{"type": kind, "source": source}, {"type": "text", "text": question}], max_tokens=2048)


def _found(there: bool, reply: Reply, good: str, bad: str) -> Outcome:
    if there:
        return yes(good)
    blocked = reply.no_answer()
    return unsure(blocked) if blocked else no(bad, reply=reply.text[:200])


def _picture(ctx: Context) -> Attempt:
    digits = str(ctx.rng.randrange(100_000, 1_000_000))
    return Attempt("image_base64", "看图", _file(ctx, "image", "image/png", digits_png(digits),
                                                "What number is in this picture?"),
                   lambda r: _found(digits in re.sub(r"\D", "", r.text), r, "认出了图里的数字", "没认出图里的数字"))


def _pdf(ctx: Context) -> Attempt:
    code = ctx.token("DOC-", 7)
    data = text_pdf(["Delivery receipt", f"Document number: {code}"])
    return Attempt("pdf_base64", "读 PDF", _file(ctx, "document", "application/pdf", data,
                                                "What is the document number in this file?"),
                   lambda r: _found(code in r.text, r, "读出了里面的编号", "没读出里面的编号"))


def _search(ctx: Context) -> Attempt:
    name = "web_search"

    def judge(reply: Reply) -> Outcome:
        results = [b for b in reply.blocks if b.get("type") == f"{name}_tool_result"]
        if any(isinstance(b.get("content"), dict) and "error" in str(b["content"].get("type")) for b in results):
            return unsure("官方的搜索这次出错了")
        if results:
            return yes("搜到了结果")
        if any(c.get("name") == name for c in reply.of_type("tool_use") + reply.of_type("server_tool_use")):
            return no("要搜索了，却没有搜索结果")
        return unsure(reply.no_answer() or "它这次没有去搜索")

    # The basic version: the newer ones also run code and cost far more.
    return Attempt(name, "联网搜索", ctx.body(
        "Please search the web for the opening year of the Sydney Opera House.", max_tokens=2048,
        tools=[{"type": "web_search_20250305", "name": name, "max_uses": 1}]), judge, sure=False)
