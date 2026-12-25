"""Command line entry: one run, one report."""

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .catalog import planned
from .config import AUTH_STYLES, MODES, PLANNED_REQUESTS, ConfigError, build
from .models import DEFAULT_MODEL
from .prompts import PromptBank, PromptBankError
from .report import render_markdown, render_text
from .runner import run_audit

TARGET_KEY_ENV = "RELAYAUDIT_TARGET_KEY"
OFFICIAL_KEY_ENV = "RELAYAUDIT_OFFICIAL_KEY"
OTHER_KEY_ENV = "RELAYAUDIT_OTHER_KEY"


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="relay-audit", description="Claude API 中转检测：模型真实性、内容完整性、用量与缓存、协议兼容性、扩展能力、性能")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--base-url", required=True, help="中转的接口地址，例如 https://relay.example")
    parser.add_argument("--key", help=f"中转的 API Key（建议改用环境变量 {TARGET_KEY_ENV}）")
    parser.add_argument("--model", default=DEFAULT_MODEL, help=f"要检测的模型（默认 {DEFAULT_MODEL}）")
    parser.add_argument("--mode", choices=MODES, default="standard",
                        help=f"standard 普通检测，{planned('standard')} 项，约 {PLANNED_REQUESTS['standard']} 次请求（默认）；"
                             f"deep 深度检测，{planned('deep')} 项，约 {PLANNED_REQUESTS['deep']} 次请求")
    parser.add_argument("--auth", choices=AUTH_STYLES, default="x-api-key", help="Key 使用的请求头")
    parser.add_argument("--prompts", type=Path, help="私有题库 JSON 文件")
    parser.add_argument("--deadline", type=float, help="总时限（秒）")
    parser.add_argument("--pace", type=float, default=1.0, metavar="SECONDS",
                        help="两次请求之间的最小间隔，默认 1 秒；号池敏感时可调大")
    parser.add_argument("--max-requests", type=int, help="每轮中转请求硬上限（含重试与第二 Key），默认按模式和选项计算")
    parser.add_argument("--allow-http", action="store_true", help="允许明文 http 地址（Key 会明文传输）")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    parser.add_argument("--out", type=Path, help="将报告写入文件")
    parser.add_argument("--fail-on-anomaly", action="store_true", help="存在不通过项时退出码为 1，用于 CI")
    parser.add_argument("--security", action="store_true",
                        help="显式启用低影响内容安全测试（可能触发拒绝或风控）；默认关闭")
    parser.add_argument("--fingerprint", nargs="?", const=3, type=int, metavar="N",
                        help="启用行为指纹，6 道选择题各重复 N 次（默认 3，最多 10）；默认关闭")
    parser.add_argument("--context-tokens", type=int, default=65_000,
                        help="深度长上下文的目标 token 数，默认 65000；可设为 100000、200000 等")
    parser.add_argument("--repeat", type=int, default=1, help="完整检测轮数，1–20；每轮保留最差结论，中断后不继续")
    parser.add_argument("--repeat-delay", type=float, default=60.0, help="轮间等待秒数，默认 60")
    parser.add_argument("--official-key-env",
                        help=f"启用官方 count_tokens 对照：保存官方 Key 的环境变量名，例如 {OFFICIAL_KEY_ENV}；不会把该 Key 发给中转")
    parser.add_argument("--other-key-env", help=f"第二个中转 Key 的环境变量名，例如 {OTHER_KEY_ENV}；用于双 Key 与缓存隔离对照")
    parser.add_argument("--balance-before", type=float, help="检测前中转余额，可选")
    parser.add_argument("--balance-after", type=float, help="检测后中转余额，可选")
    parser.add_argument("--balance-currency", default="units", help="余额单位，例如 CNY、USD、credits")
    return parser.parse_args(argv)


def _progress(state: dict) -> None:
    if sys.stderr.isatty():
        text = f"[{state['requests']}/约 {state['planned']}] {state['step']}"
        print(f"\r\033[K{text}", end="", file=sys.stderr, flush=True)


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        official_key = os.environ.get(args.official_key_env) if args.official_key_env else None
        if args.official_key_env and not official_key:
            raise ConfigError(f"环境变量 {args.official_key_env} 未设置")
        other_key = None
        if args.other_key_env:
            other_key = os.environ.get(args.other_key_env)
            if not other_key:
                raise ConfigError(f"环境变量 {args.other_key_env} 未设置")
        cfg = build(args.base_url, args.key or os.environ.get(TARGET_KEY_ENV, ""), args.model,
                    mode=args.mode, auth=args.auth, allow_http=args.allow_http, deadline_s=args.deadline,
                    pace_s=args.pace, request_cap=args.max_requests,
                    security=args.security, fingerprint_samples=args.fingerprint or 0,
                    context_tokens=args.context_tokens, repeat=args.repeat, repeat_delay=args.repeat_delay,
                    official_key=official_key, other_key=other_key,
                    balance_before=args.balance_before, balance_after=args.balance_after,
                    balance_currency=args.balance_currency)
        if args.security:
            print("已启用可选内容安全测试：这些请求可能被模型拒绝或触发网关风控。", file=sys.stderr)
        bank = PromptBank.from_file(args.prompts) if args.prompts else None
        report = run_audit(cfg, bank=bank, on_progress=_progress)
    except (ConfigError, PromptBankError, OSError) as exc:
        print(f"配置有误：{exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\n已中断", file=sys.stderr)
        return 130
    if sys.stderr.isatty():
        print("\r\033[K", end="", file=sys.stderr)

    if args.format == "json":
        output = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    else:
        output = render_markdown(report) if args.format == "markdown" else render_text(report) + "\n"
    if args.out:
        args.out.write_text(output, encoding="utf-8")
        print(f"{report['headline']['title']}。报告已写入 {args.out}")
    else:
        print(output, end="")
    if report["aborted"]:
        return 3
    return 1 if args.fail_on_anomaly and report["headline"]["verdict"] == "anomaly" else 0
