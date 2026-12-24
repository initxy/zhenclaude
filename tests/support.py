"""Shared helpers: audits run in process against the simulator."""

import itertools
import random

from relayaudit.budget import RequestBudget
from relayaudit.config import build
from relayaudit.models import profile_for
from relayaudit.probes import Context
from relayaudit.prompts import PromptBank
from relayaudit.runner import run_audit
from relayaudit.session import Session
from relayaudit.sim import PRESETS, SimClient, SimRelay, SimUpstream
from relayaudit.transcript import Transcript

KEY, OFFICIAL = "sk-target-secret-1", "sk-official-secret-1"


def audit(faults=None, *, model="claude-opus-5-6", official=True, mode="standard", seed=1, target=None, **kw):
    """Run one audit; `faults` is a preset name or SimRelay options."""
    upstream = SimUpstream(seed)
    options = PRESETS[faults] if isinstance(faults, str) else faults or {}
    client = target or SimClient(SimRelay(upstream, **options))
    cfg = build("https://relay.example", KEY, model, mode=mode, official_key=OFFICIAL if official else None)
    return run_audit(cfg, target_client=client, official_client=SimClient(upstream), seed=seed,
                     sleep=lambda s: None, **kw)


def finding(report, check):
    return next(f for f in report["findings"] if f["id"] == check)


def verdicts(report):
    return {f["id"]: f["verdict"] for f in report["findings"]}


def anomalies(report):
    return {f["id"] for f in report["findings"] if f["verdict"] == "anomaly"}


class Scripted:
    """An endpoint whose every reply comes from one function of the body."""

    def __init__(self, answer):
        self.answer = answer
        self.rng = random.Random(0)

    def handle(self, path, headers, body, account=""):
        return self.answer(body)


SERIAL = itertools.count(1)


def message(text=None, *, model="claude-opus-5-6", stop="end_turn", content=None, **usage):
    text = f"Answer {next(SERIAL)}." if text is None else text
    return 200, {
        "id": "msg_01test0000test0000test00", "type": "message", "role": "assistant", "model": model,
        "content": content if content is not None else [{"type": "text", "text": text}],
        "stop_reason": stop, "usage": {"input_tokens": 10, "output_tokens": 5, **usage}}


def context(endpoint, *, model="claude-opus-5-6", official=None, seed=1):
    cfg = build("https://relay.example", KEY, model, official_key=OFFICIAL if official else None)
    budget, log = RequestBudget(60, 600), Transcript()

    def session(side, end, key):
        return Session(side, SimClient(end), key, budget, log, sleep=lambda s: None)

    return Context(cfg, profile_for(model), session("target", endpoint, KEY),
                   session("official", official, OFFICIAL) if official else None,
                   PromptBank.builtin(), random.Random(seed))

