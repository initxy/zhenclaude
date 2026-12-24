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
    parser.add_argument("--allow-http", action="store_true", help="允许明文 http 地址（Key 会明文传输）")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    parser.add_argument("--out", type=Path, help="将报告写入文件")
    parser.add_argument("--fail-on-anomaly", action="store_true", help="存在不通过项时退出码为 1，用于 CI")
    return parser.parse_args(argv)


def _progress(state: dict) -> None:
    if sys.stderr.isatty():
        text = f"[{state['requests']}/约 {state['planned']}] {state['step']}"
        print(f"\r\033[K{text}", end="", file=sys.stderr, flush=True)


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        cfg = build(args.base_url, args.key or os.environ.get(TARGET_KEY_ENV, ""), args.model,
                    mode=args.mode, auth=args.auth, allow_http=args.allow_http, deadline_s=args.deadline)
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
