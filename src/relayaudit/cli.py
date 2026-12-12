"""Command line entry. Probe families come online one by one; the run
report always names what was and was not executed."""

import argparse
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .budget import RequestBudget
from .config import OFFICIAL_HOST, ConfigError, build, read_official_key
from .http import HTTPClient, proxy_from_env
from .probes.signature import run_signature_probe
from .redact import Redactor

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


def run(cfg, official_key, deadline_s):
    target_host = urlsplit(cfg.target.base_url).netloc
    target = make_client(target_host, cfg.timeout, cfg.max_response_bytes)
    redactor = Redactor([cfg.target.key] + ([official_key] if official_key else []))
    budget = RequestBudget(cfg.max_target_requests, deadline_s)
    report = {"tool": "relay-audit", "version": __version__, "model": cfg.target.model,
              "target": target_host, "probes": {}, "skipped": []}

    if not official_key:
        report["skipped"].append({
            "probe": "signature",
            "reason": "no official key: provide --official-key, $%s or the mode-600 file"
                      % OFFICIAL_KEY_ENV,
        })
    else:
        official = make_client(OFFICIAL_HOST, cfg.timeout, cfg.max_response_bytes)
        evidence = run_signature_probe(target, cfg.target.key, official, official_key,
                                       budget, cfg.target.model)
        report["probes"]["signature"] = evidence

    report["requests"] = {"target": budget.target_calls, "official": budget.official_calls}
    return redactor.jsonish(report)


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        official_key = read_official_key(args.official_key, OFFICIAL_KEY_ENV,
                                          DEFAULT_OFFICIAL_KEY_FILE)
        cfg = build(args.base_url, args.key or "", args.model, official_key, args.json)
        report = run(cfg, official_key, args.deadline)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    signature = report["probes"].get("signature")
    if signature:
        print(f"signature probe: available={signature['available']} "
              f"replays={len(signature.get('replays', []))} "
              f"target_requests={report['requests']['target']}")
    for skipped in report["skipped"]:
        print(f"skipped {skipped['probe']}: {skipped['reason']}")
    print("purity, counting and stability probes are not implemented in this build")
    return 0
