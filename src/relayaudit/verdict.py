"""Verdict model shared by every probe family and the scoring engine.

A finding is one check with one of three states. UNKNOWN means the evidence
to decide does not exist (no official key, an undocumented model, an
endpoint that refused the probe) — never a guess dressed as a pass.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    PASS = "pass"
    ANOMALY = "anomaly"
    UNKNOWN = "unknown"


@dataclass
class Finding:
    family: str
    check: str
    verdict: Verdict
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)
    hard_cap: int | None = None  # set when this anomaly caps the whole score


@dataclass
class ProbeResult:
    family: str
    available: bool
    findings: list[Finding]
    raw: dict[str, Any] = field(default_factory=dict)
    unavailable_reason: str | None = None
