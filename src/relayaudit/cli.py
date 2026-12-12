"""Command line entry: one run, every available family, one report."""

import argparse
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .budget import BudgetExceeded
from .config import OFFICIAL_HOST, ConfigError, build, read_official_key
from .http import HTTPClient, ResponseTooLarge, proxy_from_env
from .redact import Redactor
from .report import render
from .runner import run_all

OFFICIAL_KEY_ENV = "RELAYAUDIT_OFFICIAL_KEY"
TARGET_KEY_ENV = "RELAYAUDIT_TARGET_KEY"
DEFAULT_OFFICIAL_KEY_FILE = Path.home() / ".config" / "relay-audit" / "official-key"
DEFAULT_DEADLINE_S = 300.0


def make_client(host: str, timeout: float, max_bytes: int) -> HTTPClient:
    proxy = proxy_from_env(os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy"))
    return HTTPClient(host, proxy=proxy, timeout=timeout, max_bytes=max_bytes)


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="relay-audit",
        description="Audit an Anthropic Messages relay for injection and request fidelity.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--base-url", required=True, help="https host root of the relay under test")
    parser.add_argument("--key", default=os.environ.get(TARGET_KEY_ENV),
                        help=f"target key (default: ${TARGET_KEY_ENV})")
    parser.add_argument("--model", default=None)
    parser.add_argument("--official-key", default=None,
                        help=f"official Console key (default: ${OFFICIAL_KEY_ENV} or "
                             f"{DEFAULT_OFFICIAL_KEY_FILE}, mode 600)")
    parser.add_argument("--deadline", type=float, default=DEFAULT_DEADLINE_S)
    parser.add_argument("--json", action="store_true", help="emit the machine report")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        official_key = read_official_key(args.official_key, OFFICIAL_KEY_ENV,
                                          DEFAULT_OFFICIAL_KEY_FILE)
        cfg = build(args.base_url, args.key or "", args.model, official_key, args.json)
        target = make_client(urlsplit(cfg.target.base_url).netloc,
                             cfg.timeout, cfg.max_response_bytes)
        official = make_client(OFFICIAL_HOST, cfg.timeout, cfg.max_response_bytes) \
            if official_key else None
        report = run_all(cfg, target, official, args.deadline)
        redactor = Redactor([cfg.target.key] + ([official_key] if official_key else []))
        report = redactor.jsonish(report)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    except BudgetExceeded as exc:
        print(f"run stopped: {exc}", file=sys.stderr)
        return 3
    except ResponseTooLarge as exc:
        print(f"run stopped: {exc}", file=sys.stderr)
        return 3
    except OSError as exc:
        print(f"network error: {exc}", file=sys.stderr)
        return 3

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render(report))
    return 0
