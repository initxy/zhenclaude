"""Verdict model shared by every probe.

- pass:     the check ran and the expected behaviour was observed
- anomaly:  the check ran and contradicts the expected behaviour
- unknown:  the check ran but the evidence cannot decide it
- info:     a measurement or a clue that is never judged
- skipped:  the check did not run (not part of this mode, no official key)

UNKNOWN is never folded into PASS: a report always says what it could not
decide and why.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    PASS = "pass"
    ANOMALY = "anomaly"
    UNKNOWN = "unknown"
    INFO = "info"
    SKIPPED = "skipped"


SEVERITIES = ("critical", "major", "minor")

# What a verdict rests on, strongest first.
BASES = {
    "official_live": "请官方接口当场核对",
    "documented": "官方文档里写明的",
    "snapshot": "别人公开的参考数字",
    "observed": "这次直接看到的",
    "heuristic": "按经验判断",
}


@dataclass
class Finding:
    check: str
    verdict: Verdict
    detail: str
    basis: str = "observed"
    severity: str | None = None
    observed: dict[str, Any] = field(default_factory=dict)
    expected: dict[str, Any] = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)

    def __post_init__(self):
        if self.basis not in BASES:
            raise ValueError(f"unknown basis: {self.basis}")
        if self.verdict is Verdict.ANOMALY:
            if self.severity not in SEVERITIES:
                raise ValueError(f"anomaly {self.check} needs a severity")
        else:
            self.severity = None


def passed(check, detail, **kw) -> Finding:
    return Finding(check, Verdict.PASS, detail, **kw)


def anomaly(check, severity, detail, **kw) -> Finding:
    return Finding(check, Verdict.ANOMALY, detail, severity=severity, **kw)


def unknown(check, detail, **kw) -> Finding:
    return Finding(check, Verdict.UNKNOWN, detail, **kw)


def info(check, detail, **kw) -> Finding:
    return Finding(check, Verdict.INFO, detail, **kw)


def skipped(check, detail, **kw) -> Finding:
    return Finding(check, Verdict.SKIPPED, detail, **kw)
