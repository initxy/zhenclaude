"""What went wrong with a request, in words a visitor can act on.

A status code alone is not enough. Gateways put a spent balance behind a 403,
a missing account behind a 503, an upstream 429 behind a 500, and some answer
200 with the error written where the reply should be. So the kind comes from
the status, the error object and the gateway's own words together. The words
only pick the explanation; the report always quotes them next to it.
"""

import re
import socket
import ssl
from dataclasses import dataclass

from .http import BlockedAddress, ResponseTooLarge


@dataclass(frozen=True)
class Kind:
    name: str
    means: str
    todo: str
    code: str  # the report's `aborted.code` when the first request fails this way
    # False: only this request was turned down, which its own check judges.
    general: bool = True


KINDS = {
    "limited": Kind("触发限流", "单位时间内的请求数超过限制。限制可能来自中转，也可能来自其上游账号。",
                    "等待数分钟后重测；若持续出现，向中转确认该 Key 每分钟允许的请求数。", "quota"),
    "overloaded": Kind("上游过载", "中转的上游暂时无法处理更多请求，与 Key 无关。", "稍后重测。", "upstream"),
    "no_money": Kind("余额不足", "该 Key 的余额或额度已用尽。", "充值或调高该 Key 的额度后重测。", "quota"),
    "bad_key": Kind("API Key 无效", "中转拒绝了该 Key：可能复制不完整、已过期或已停用。",
                    "重新复制 Key；若仍失败，在“高级选项”中更换鉴权方式。", "auth"),
    "client_only": Kind("仅限指定客户端", "中转只接受 Claude Code 等指定客户端的请求，其他请求均被拒绝。",
                        "向中转申请不限制客户端的 Key；没有此类 Key 时无法检测。", "auth"),
    "guard": Kind("被防护页拦截", "请求被 Cloudflare 等防护页拦截，未到达中转接口。",
                  "请中转对接口路径放行，或改用没有防护页的地址。", "auth"),
    "forbidden": Kind("无访问权限", "该 Key 无权使用此型号，或请求被中转的规则拒绝。",
                      "更换型号，或向中转确认该 Key 可用的型号。", "auth", general=False),
    "bad_request": Kind("请求被拒绝", "中转判定请求无效，未转发给模型。", "更换型号重测；若仍失败，将中转返回的原文提供给其客服。",
                        "rejected", general=False),
    "not_found": Kind("接口或型号不存在", "中转没有该接口路径，或没有该型号。", "核对接口地址，或更换型号。",
                      "rejected", general=False),
    "too_large": Kind("请求体过大", "请求长度超过中转的限制。", "这是中转自身的限制，长文本场景可能不可用。", "rejected", general=False),
    "no_channel": Kind("无可用渠道", "中转当前没有可用于该型号的上游账号。", "更换型号或稍后重测；若持续出现，联系中转。", "upstream"),
    "server": Kind("服务端错误", "中转或其上游发生故障，与填写内容无关。", "数分钟后重测；若持续出现，将返回原文提供给中转。", "upstream"),
    "gateway": Kind("网关无响应", "域名可以访问，但后端服务没有响应，可能正在停机或重启。", "数分钟后重测；若持续出现，联系中转。", "upstream"),
    "timeout": Kind("响应超时", "在时限内没有收到完整响应。", "更换时段重测；若频繁出现，说明该服务不稳定。", "network"),
    "dns": Kind("域名解析失败", "该域名不存在或无法解析。", "从中转后台重新复制接口地址。", "network"),
    "tls": Kind("证书校验失败", "该地址的 HTTPS 证书无效或已过期。为保护 Key，请求没有发出。", "核对接口地址，或联系中转更新证书。", "network"),
    "network": Kind("连接失败", "无法与该地址建立连接。", "核对接口地址，或稍后重测。", "network"),
    "blocked": Kind("地址不可检测", "该地址指向内网或本机，本站无法访问。", "填写中转的公网地址。", "blocked"),
    "redirect": Kind("接口被重定向", "中转将请求重定向到另一地址。为避免泄露 Key，没有跟随跳转。", "确认新地址可信后，直接使用新地址检测。", "network"),
    "not_claude": Kind("非 Claude 接口格式", "返回内容不是 Anthropic Messages 格式，可能是网页，也可能是 OpenAI 格式的接口。",
                       "填写 Claude（Anthropic）格式的接口地址。", "protocol"),
    "empty": Kind("响应为空", "状态码为 200，但没有返回任何内容。", "稍后重测；若持续出现，联系中转。", "protocol"),
    "stock": Kind("固定内容回复", "不同问题得到同一句回答，未经模型生成。检测请求很可能被中转或其上游拦截。",
                  "将该回复原文提供给中转询问原因，或更换 Key 后重测。", "upstream"),
}

BY_STATUS = {401: "bad_key", 402: "no_money", 403: "forbidden", 404: "not_found", 405: "not_found", 408: "timeout",
             413: "too_large", 429: "limited", 502: "gateway", 503: "server", 504: "gateway", 529: "overloaded"}
BY_TYPE = {"rate_limit_error": 429, "overloaded_error": 529, "authentication_error": 401, "billing_error": 402,
           "permission_error": 403, "not_found_error": 404, "invalid_request_error": 400, "request_too_large": 413,
           "timeout_error": 504, "api_error": 500}
# (words, kind, the status this amounts to; None keeps the one that came)
WORDS = (
    (r"only.{0,60}(?:claude.?code|claude.?cli|official client)|(?:仅限?|只)(?:能|限|支持|允许|供).{0,20}(?:claude.?code|客户端)",
     "client_only", 403),
    (r"insufficient.{0,20}(?:quota|balance|credit|fund)|credit balance is too low|exceeded your current quota|"
     r"(?:额度|余额)(?:不足|不够|已?用完|已?用尽|耗尽)|欠费", "no_money", 402),
    (r"no.{0,20}available.{0,20}(?:channel|account|provider)|(?:channel|account|provider)s?.{0,20}(?:not |un)available|"
     r"(?:无|没有)可用的?(?:渠道|账号|账户|通道|线路)", "no_channel", None),
    (r"rate.?limit|too many requests|(?<!\d)429(?!\d)|concurren\w+.{0,30}(?:limit|exceed)|(?:请求|访问)(?:过于|太)频繁|限流|限速|"
     r"并发.{0,10}(?:超|上限|限制)|负载.{0,4}饱和", "limited", 429),
    (r"overloaded|(?<!\d)529(?!\d)|过载|(?:系统|服务|服务器)?繁忙", "overloaded", 529),
    (r"(?:invalid|incorrect|expired).{0,12}(?:api.?key|(?<![a-z_])token\b)|(?:无效|过期|错误)的?(?:令牌|密钥|key)|"
     r"(?:令牌|密钥).{0,8}(?:过期|无效|禁用|停用)", "bad_key", 401),
)
CHALLENGE = re.compile(r"just a moment|cf-chl|challenge-platform|attention required|used cloudflare to restrict", re.I)
ERROR_FIRST = re.compile(r'\W*(?:(?:api |http |upstream |internal )?error|http [45]\d\d|错误|请求失败|调用失败|\{\s*"?(?:error|code)\b)', re.I)
CODE_FIRST = re.compile(r"\W*[45]\d\d\b")


@dataclass(frozen=True)
class Failure:
    kind: str
    status: int  # what it amounts to: 429 also when the relay hid it in a 200
    http: int  # what came over the wire, 0 for no reply at all
    said: str = ""
    wait_s: float = 0.0

    @property
    def name(self) -> str:
        return KINDS[self.kind].name

    def why(self) -> str:
        """For the brackets behind "this did not work"."""
        code = f" {self.http}" if self.http else ""
        return f"{self.name}{code}" + (f"：{self.said[:120]}" if self.said and self.http else "")

    def answered(self) -> str:
        """For a sentence that already says the request was turned down."""
        return f"返回 {self.http}" + (f"：{self.said[:120]}" if self.said else "")


def own_words(message, text: str) -> str:
    """What the endpoint said about it, whatever shape it chose."""
    said = ""
    if isinstance(message, dict):
        error = message.get("error")
        inner = error if isinstance(error, dict) else message
        said = next((str(inner[k]) for k in ("message", "msg", "detail", "error", "code") if inner.get(k)), "")
    elif re.search(r"<html|<!doctype", text[:2000], re.I):
        title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        said = title.group(1) if title else ""
    else:
        said = text
    return " ".join(said.split())[:200]


def _by_words(words: str, http: int) -> tuple[str, int] | None:
    for pattern, kind, status in WORDS:
        if re.search(pattern, words, re.I):
            return kind, status or (http if http != 200 else 503)
    return None


def from_response(http: int, headers: dict, message: dict | None, text: str) -> Failure | None:
    """None when the reply is a Claude message that says something."""
    said = own_words(message, text)
    try:
        wait = max(0.0, float(headers.get("retry-after", "")))
    except ValueError:
        wait = 0.0

    def failed(kind: str, status: int | None = None, words: str | None = None) -> Failure:
        return Failure(kind, http if status is None else status, http, said if words is None else words, wait)

    if 300 <= http < 400:
        return failed("redirect", words=headers.get("location", "")[:200])
    if http != 200:
        if headers.get("cf-mitigated") == "challenge" or message is None and CHALLENGE.search(text[:20000]):
            return failed("guard", 403)
        error = message.get("error") if message else None
        words = said + " " + (" ".join(str(error.get(k) or "") for k in ("type", "code")) if isinstance(error, dict) else "")
        # A plain 429 or 404 needs no reading, except for a balance that ran out.
        found = _by_words(words, http)
        if found and (http not in (404, 413, 429, 529) or found[0] in ("no_money", "client_only", "no_channel")):
            return failed(*found)
        return failed(BY_STATUS.get(http) or ("gateway" if 520 <= http <= 527 else "server" if http >= 500 else "bad_request"))

    if message is None:
        return failed("not_claude" if text.strip() else "empty")
    content = message.get("content")
    if message.get("type") == "error" or (message.get("error") and not content):
        error = message.get("error") if isinstance(message.get("error"), dict) else {}
        status = BY_TYPE.get(str(error.get("type")))
        code = error.get("code") or message.get("code")
        if status is None and str(code).isdigit() and 400 <= int(code) < 600:
            status = int(code)
        found = _by_words(said, http)
        if status is None or found and status in (400, 500):
            return failed(*(found or ("server", 500)))
        return failed(BY_STATUS.get(status) or ("server" if status >= 500 else "bad_request"), status)
    if message.get("type") != "message" and not isinstance(content, list):
        return failed("not_claude")
    return _hidden(message, content if isinstance(content, list) else None, failed)


def _hidden(message: dict, content: list | None, failed) -> Failure | None:
    """A 200 with nothing in it, or with an error where the answer belongs."""
    usage = message.get("usage") if isinstance(message.get("usage"), dict) else {}
    counted = any(isinstance(v, int) and v > 0 for v in usage.values())
    if content == [] and not counted and message.get("stop_reason") not in ("refusal", "max_tokens"):
        return failed("empty", words="")
    if not content or any(not isinstance(b, dict) or b.get("type") != "text" for b in content):
        return None
    text = " ".join(" ".join(str(b.get("text") or "") for b in content).split())
    if len(text) > 300:
        return None
    # A bare number proves nothing: 429 can be the right answer to a sum. Nor
    # do words alone, since a model may write about limits. Where no tokens
    # were counted at all, though, no model was asked.
    plain = ERROR_FIRST.match(text)
    found = _by_words(text if plain else re.sub(r"\d+", " ", text), 200)
    if found and (plain or not counted or CODE_FIRST.match(text)):
        return failed(*found, words=text[:200])
    return None


def from_exception(exc: Exception) -> Failure:
    said = str(exc)[:200]
    if isinstance(exc, BlockedAddress):
        kind = "blocked"
    elif isinstance(exc, socket.gaierror):
        kind = "dns"
    elif isinstance(exc, TimeoutError):
        kind = "timeout"
    elif isinstance(exc, ssl.SSLError):
        kind = "tls"
    elif isinstance(exc, ResponseTooLarge):
        kind = "not_claude"
    else:
        kind = "network"
    return Failure(kind, 0, 0, said)


def _span(seconds: float) -> str:
    return f"{seconds:.0f} 秒" if seconds < 90 else f"{seconds / 60:.0f} 分钟" if seconds < 5400 else f"{seconds / 3600:.0f} 小时"


def summarise(noted: list[tuple[str, Failure, bool]], cause: str | None) -> list[dict]:
    """One entry per kind, the one that ended the run first. `noted` holds
    (exchange, failure, whether a second try went through)."""
    entries: dict[str, dict] = {}
    for exchange, failure, recovered in noted:
        kind = KINDS[failure.kind]
        if not kind.general and failure.kind != cause:
            continue
        entry = entries.setdefault(failure.kind, {
            "kind": failure.kind, "name": kind.name, "means": kind.means, "todo": kind.todo, "count": 0, "status": [],
            "said": [], "recovered": True, "evidence": []})
        entry["count"] += 1
        entry["recovered"] = entry["recovered"] and recovered
        if failure.http and failure.http not in entry["status"]:
            entry["status"].append(failure.http)
        if failure.http and failure.said and failure.said not in entry["said"] and len(entry["said"]) < 2:
            entry["said"].append(failure.said)
        if failure.wait_s > 30:
            entry["todo"] = f"中转要求等待约 {_span(failure.wait_s)}，届时重测。"
        entry["evidence"].append(exchange)
    return sorted(entries.values(), key=lambda e: (e["kind"] != cause, e["recovered"], -e["count"]))
