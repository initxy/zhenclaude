"""Every way a request can fail gets a cause and an advice, and an ordinary
answer is never taken for an error."""

import json
import socket
import ssl
import unittest

from relayaudit.config import MODES
from relayaudit.failures import KINDS, from_exception, from_response
from relayaudit.http import BlockedAddress, Response
from relayaudit.probes import protocol
from relayaudit.report import render_markdown, render_text
from relayaudit.sim import SimClient, SimRelay, SimUpstream
from support import Scripted, audit, context, finding, message, problems
from test_audit import COLLOQUIAL, SCHEMA, violations


def kind(http, body, headers=None):
    text = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)
    failure = from_response(http, headers or {}, body if isinstance(body, dict) else None, text)
    return failure and (failure.kind, failure.status)


def said(text, **usage):
    return message(text, **usage)[1]


class Recognised(unittest.TestCase):
    def check(self, cases):
        for http, body, expected in cases:
            with self.subTest(http=http, body=body):
                self.assertEqual(kind(http, body), expected)

    def test_by_status(self):
        def error(text="no"):
            return {"type": "error", "error": {"type": "x", "message": text}}
        self.check([(401, error(), ("bad_key", 401)), (402, error(), ("no_money", 402)), (403, error(), ("forbidden", 403)),
                    (404, error(), ("not_found", 404)), (400, error(), ("bad_request", 400)), (413, error(), ("too_large", 413)),
                    (429, error(), ("limited", 429)), (500, error(), ("server", 500)), (502, "", ("gateway", 502)),
                    (504, "", ("gateway", 504)), (522, "<html>", ("gateway", 522)), (529, error(), ("overloaded", 529)),
                    (418, "", ("bad_request", 418)), (302, "", ("redirect", 302))])

    def test_what_gateways_write_behind_another_status(self):
        def new_api(text, code=""):
            return {"error": {"message": text, "type": "new_api_error", "code": code}}
        self.check([
            (403, new_api("用户额度不足, 剩余额度: ＄0.01", "insufficient_user_quota"), ("no_money", 402)),
            (429, new_api("You exceeded your current quota"), ("no_money", 402)),
            (503, new_api("分组 default 下模型 claude-opus-5-6 无可用渠道（distributor）", "model_not_found"), ("no_channel", 503)),
            (503, {"error": "No available accounts"}, ("no_channel", 503)),
            (500, {"error": {"message": "upstream returned status 429: Too Many Requests"}}, ("limited", 429)),
            (500, {"message": "当前分组上游负载已饱和，请稍后再试"}, ("limited", 429)),
            (400, {"error": {"message": "This credential is only authorized for use with Claude Code"}}, ("client_only", 403)),
            (403, {"error": "仅支持 Claude Code 客户端"}, ("client_only", 403)),
            (401, {"code": 401, "msg": "无效的令牌"}, ("bad_key", 401)),
            (400, {"error": {"message": "max_tokens: Invalid value, must be an integer"}}, ("bad_request", 400)),
            (400, {"error": {"message": "invalid `max_tokens` value"}}, ("bad_request", 400)),
            (404, {"error": {"message": "model: claude-x-0"}}, ("not_found", 404))])

    def test_an_error_dressed_up_as_a_success(self):
        silent = dict(input_tokens=0, output_tokens=0)
        self.check([
            (200, {"type": "error", "error": {"type": "rate_limit_error", "message": "slow down"}}, ("limited", 429)),
            (200, {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}, ("overloaded", 529)),
            (200, {"error": {"code": 429, "message": "busy"}}, ("limited", 429)),
            (200, {"error": {"message": "余额不足，请充值"}}, ("no_money", 402)),
            (200, {"error": "something broke"}, ("server", 500)),
            (200, said("Rate limit exceeded, please retry", **silent), ("limited", 429)),
            (200, said("API Error: 429 too many requests"), ("limited", 429)),
            (200, said("当前没有可用的账号", **silent), ("no_channel", 503)),
            (200, message(content=[], **silent)[1], ("empty", 200)),
            (200, "", ("empty", 200)), (200, "<html><title>Welcome</title></html>", ("not_claude", 200)),
            (200, {"object": "chat.completion", "choices": []}, ("not_claude", 200))])

    def test_ordinary_answers_are_left_alone(self):
        for text in ("This is about parcel PKG-1.", "I could not find it, please try again later.", "OK",
                     "The remainder is 429.", "429", "429 is the remainder.", "529", "There is no limit on the rate of returns, so 503 parcels are fine.",
                     "If the service is overloaded the page shows a rate limit error."):
            self.assertIsNone(kind(200, said(text)), text)
        for text in ("Decline this", "429"):
            self.assertIsNone(kind(200, said(text, input_tokens=0, output_tokens=0)), text)
        self.assertIsNone(kind(200, message(content=[], stop="refusal")[1]))

    def test_a_protection_page(self):
        page = "<!DOCTYPE html><html><head><title>Just a moment...</title></head></html>"
        for status in (403, 503):
            self.assertEqual(kind(status, page), ("guard", 403))
        self.assertEqual(kind(403, "", {"cf-mitigated": "challenge"}), ("guard", 403))

    def test_without_a_reply(self):
        for exc, expected in ((socket.gaierror(-2, "Name or service not known"), "dns"), (TimeoutError("timed out"), "timeout"),
                              (ssl.SSLCertVerificationError("certificate has expired"), "tls"),
                              (ConnectionRefusedError(111, "refused"), "network"), (BlockedAddress("内网"), "blocked"),
                              (ConnectionResetError(), "network")):
            self.assertEqual(from_exception(exc).kind, expected)

    def test_every_kind_says_what_it_means_and_what_to_do(self):
        codes = set(SCHEMA["properties"]["aborted"]["properties"]["code"]["enum"])
        for name, k in KINDS.items():
            self.assertIn(k.code, codes, name)
            for text, limit in ((k.name, 14), (k.means, 60), (k.todo, 60)):
                self.assertTrue(0 < len(text) <= limit, (name, text, len(text)))
                self.assertIsNone(COLLOQUIAL.search(text), text)


class Explained(unittest.TestCase):
    """What the visitor reads when a run cannot be finished."""

    def run_with(self, status, body, after=0, **kw):
        relay, calls = SimRelay(SimUpstream(1)), iter(range(10**6))

        def answer(request):
            return relay.handle("/v1/messages", {}, request) if next(calls) < after else (status, body)
        return audit(target=SimClient(Scripted(answer)), **kw)

    def test_the_title_names_the_cause_and_the_summary_says_what_to_do(self):
        for status, body, name, code, sent in (
                (429, {"error": {"message": "too many requests"}}, "触发限流", "quota", 2),
                (401, {"error": {"message": "bad key"}}, "API Key 无效", "auth", 1),
                (403, {"error": {"message": "用户额度不足"}}, "余额不足", "quota", 1),
                (503, {"error": {"message": "无可用渠道"}}, "无可用渠道", "upstream", 2)):
            with self.subTest(name=name):
                report = self.run_with(status, body)
                self.assertEqual(report["headline"]["title"], f"无法检测：{name}")
                self.assertEqual(report["headline"]["verdict"], "unreachable")
                self.assertEqual((report["aborted"]["code"], report["requests"]["sent"]), (code, sent))
                trouble = report["trouble"][0]
                self.assertEqual((trouble["name"], trouble["count"], trouble["status"]), (name, sent, [status]))
                self.assertEqual(report["headline"]["summary"], trouble["todo"])
                self.assertEqual(violations(report, SCHEMA), [])
                for text in (render_text(report), render_markdown(report)):
                    self.assertIn(trouble["means"], text)
                    if body.get("error"):
                        self.assertIn(body["error"]["message"], text)

    def test_an_address_of_another_kind(self):
        for http, reply, name in ((200, b'{"object": "chat.completion", "choices": []}', "非 Claude 接口格式"),
                                  (200, b"<html><title>Welcome</title></html>", "非 Claude 接口格式"), (200, b"", "响应为空"),
                                  (404, b"<html><title>404 Not Found</title></html>", "接口或型号不存在")):
            class Other(SimClient):
                def post(self, *args, **kw):
                    return Response(http, {}, reply, 1, 1)
            report = audit(target=Other(None))
            self.assertEqual(report["headline"]["title"], f"无法检测：{name}")
            self.assertEqual(violations(report, SCHEMA), [])

    def test_a_relay_that_starts_to_limit_half_way(self):
        for status, body in ((429, {"type": "error", "error": {"type": "rate_limit_error", "message": "slow down"}}),
                             (200, said("429 Too Many Requests", input_tokens=0, output_tokens=0))):
            report = self.run_with(status, body, after=6)
            self.assertEqual(report["headline"]["title"], "检测中断：触发限流")
            self.assertEqual(problems(report), set())
            self.assertLessEqual(report["requests"]["sent"], 10)
            trouble = report["trouble"][0]
            self.assertEqual((trouble["kind"], trouble["status"], trouble["recovered"]), ("limited", [status], False))
            self.assertEqual({e["failure"]["name"] for e in report["exchanges"] if e["failure"]}, {"触发限流"})
            self.assertIn("触发限流", finding(report, "success_rate")["detail"])

    def test_a_run_that_is_cut_at_the_last_request_says_why(self):
        usual = audit(target=SimClient(SimRelay(SimUpstream(1))))["requests"]["sent"]
        report = self.run_with(429, {"error": {"message": "slow down"}}, after=usual - 1)
        self.assertEqual(report["headline"]["title"], "检测中断：触发限流")
        self.assertIn("限流", report["stopped_early"])

    def test_one_hiccup_is_noted_and_does_not_alarm(self):
        relay, injected = SimRelay(SimUpstream(1)), []

        def answer(request):
            # A real tool request is retried; synthetic 4xx probes are not.
            if request.get("tools") and not injected:
                injected.append(True)
                return 529, {"error": {"message": "overloaded"}}
            return relay.handle("/v1/messages", {}, request)
        notes = []
        report = audit(target=SimClient(Scripted(answer)), on_progress=lambda s: notes.append(s["note"]))
        self.assertEqual((report["trouble"][0]["recovered"], report["trouble"][0]["count"]), (True, 1))
        self.assertIsNone(report["stopped_early"])
        self.assertNotIn("上游过载（", render_text(report))
        self.assertIn("上游过载，10 秒后重试", notes)
        self.assertIsNone(notes[-1])

    def test_requests_that_should_fail_are_no_trouble(self):
        for mode in MODES:
            self.assertEqual(audit(mode=mode)["trouble"], [])
        self.assertEqual(audit({"no_media": True}, mode="deep")["trouble"], [])

    def test_a_long_wait_is_passed_on(self):
        class Slow(SimClient):
            def post(self, *args, **kw):
                return Response(429, {"retry-after": "7200"}, b"{}", 1, 1)
        report = audit(target=Slow(None))
        self.assertEqual(report["requests"]["sent"], 1)
        self.assertIn("约 2 小时", report["headline"]["summary"])

    def test_the_stock_sentence_is_quoted_below_and_not_in_the_headline(self):
        stock = "Sorry, please ask about something else."
        report = audit({"stock_answer": stock})
        self.assertEqual(report["trouble"][0]["said"], [stock])
        self.assertIn(stock, render_text(report))
        self.assertNotIn(stock, json.dumps(report["headline"], ensure_ascii=False))
        self.assertEqual({e["failure"]["kind"] for e in report["exchanges"]}, {"stock"})

    def test_a_hidden_limit_does_not_count_as_an_answer_to_a_made_up_model(self):
        hidden = Scripted(lambda body: message("Error: 429 rate limit") if body["model"] != "claude-opus-5-6" else message())
        found = {f.check: f for f in protocol.run(context(hidden))}
        self.assertEqual(found["unknown_model"].verdict, "unknown")


if __name__ == "__main__":
    unittest.main()
