"""Snapshot baselines for runs without an official key.

Every value names its published source and the day it was recorded. These
are frozen constants from other auditors' public tables, not live
measurements: they cover a few minimal shapes only, and anything not listed
stays UNKNOWN. New models never enter this table until measured against the
official API.
"""

from dataclasses import dataclass

BUILT = "2026-12-12"

# Minimal "hi" request total input tokens (input + cache write + cache read),
# one user message, no system. Sources: chanshui hi table and
# wxmb01/Claude-Detection F_HI_REF, cross-checked in the relay-detector
# research notes (2026-12-11).
@dataclass(frozen=True)
class Baseline:
    value: int
    source: str
    built: str


HI_BASELINE = {
    "claude-opus-5-5": Baseline(10, "chanshui hi table; wxmb01 F_HI_REF", BUILT),
    "claude-sonnet-5-5": Baseline(10, "chanshui hi table", BUILT),
    "claude-haiku-5-5": Baseline(10, "chanshui hi table", BUILT),
    "claude-fable-5": Baseline(10, "chanshui hi table", BUILT),
    "claude-opus-4-7": Baseline(13, "chanshui hi table", BUILT),
    "claude-opus-4-8": Baseline(8, "chanshui hi table", BUILT),
    "claude-opus-4-6": Baseline(8, "chanshui hi table", BUILT),
}

# Smallest prompt (tokens) that triggers a 1h cache breakpoint per model.
# Source: wxmb01/Claude-Detection S2 thresholds. Models not listed have no
# public threshold and the cache probe reports UNKNOWN.
CACHE_MIN_TOKENS = {
    "claude-opus-4-6": Baseline(4096, "wxmb01 S2", BUILT),
    "claude-opus-4-7": Baseline(2048, "wxmb01 S2", BUILT),
    "claude-sonnet-4-6": Baseline(1024, "wxmb01 S2", BUILT),
}

# Identity sentences auditors match in <dump> replies. Source: wxmb01 S20
# and chanshui behaviorInjection keyword tables.
IDENTITY_KEYWORDS = (
    "you are claude code, anthropic's official cli",
    "you are a claude agent, built on anthropic's claude agent sdk",
    "you are claude code, anthropic's official cli for claude",
)

# Response headers that name a pool or a known gateway stack.
POOL_HEADERS = ("anthropic-ratelimit-unified-",)
GATEWAY_HEADERS = ("x-new-api-version", "x-oneapi-request-id", "new-api-request-id",
                   "x-veloera-request-id", "x-litellm-")
