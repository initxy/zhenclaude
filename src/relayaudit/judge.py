"""Roll findings up into one verdict per dimension and one headline.

There is deliberately no total score. "The signature is forged" and "the
stream is buffered" do not belong on the same scale, and a number hides
which one happened. A missing feature is not fraud either: gaps are counted
apart and never decide the headline.
"""

from .catalog import CHECKS, DIMENSIONS, NUMBERS
from .verdict import SEVERITIES, Finding, Verdict

SERIOUS = ("critical", "major")
GAPS = "features"
RESULTS = ("fail", "warn", "gap", "pass", "unknown", "info", "skipped")
SIGNED = ("signature_tamper", "signature_binding")


def result_of(finding: Finding) -> str:
    """The word a row carries: an anomaly is a failure, a warning or a gap."""
    if finding.verdict is not Verdict.ANOMALY:
        return finding.verdict.value
    if CHECKS[finding.check].dimension == GAPS:
        return "gap"
    return "fail" if finding.severity in SERIOUS else "warn"


def worst(counts: dict[str, int]) -> str:
    """The result that names a group. One that only could not be decided does
    not hide what passed."""
    return next((r for r in RESULTS if counts[r]), "skipped")


def tally(findings: list[Finding]) -> dict[str, int]:
    counts = dict.fromkeys(RESULTS, 0)
    for finding in findings:
        counts[result_of(finding)] += 1
    return counts


def _names(findings: list[Finding], *results: str) -> str:
    found = sorted((f for f in findings if result_of(f) in results), key=lambda f: SEVERITIES.index(f.severity))
    return "；".join(CHECKS[f.check].problem for f in found)


def dimensions(findings: list[Finding]) -> list[dict]:
    rows = []
    for number, (key, name, about) in enumerate(DIMENSIONS, 1):
        items = [f for f in findings if CHECKS[f.check].dimension == key]
        counts = tally(items)
        rows.append({"id": key, "number": str(number), "name": name, "about": about, "status": worst(counts), "counts": counts})
    return rows


def headline(findings: list[Finding], stopped: str | None = None, cause: dict | None = None) -> dict:
    """`cause` is the failure that ended the run, as failures.summarise puts it."""
    counts = tally(findings)
    failed = "，".join(f"{counts[key]} 项{word}" for key, word in (("fail", "不通过"), ("warn", "警告")) if counts[key])
    named = _names(findings, "fail", "warn")
    cut = f"检测中断：{cause['name'] if cause else stopped}" if stopped or cause else ""
    if counts["fail"]:
        return {"verdict": "anomaly", "title": failed, "summary": f"{named}。{f'{cut}。' if cut else ''}"}
    if cause and (cause["kind"] == "stock" or not counts["pass"] + counts["warn"]):
        return {"verdict": "unreachable", "title": f"无法检测：{cause['name']}", "summary": cause["todo"]}
    if cut:
        left = cause["todo"] if cause else f"{counts['skipped']} 项未检测。"
        return {"verdict": "unverified", "title": cut, "summary": f"{f'{failed}：{named}。' if failed else ''}{left}"}
    if counts["warn"]:
        return {"verdict": "minor", "title": failed, "summary": f"{named}。"}
    signed = {f.check: f.verdict for f in findings if f.check in SIGNED}
    if signed.get(SIGNED[0]) is Verdict.PASS and signed.get(SIGNED[1]) in (Verdict.PASS, Verdict.SKIPPED):
        return {"verdict": "clean", "title": "未发现异常",
                "summary": f"{counts['pass']} 项通过" + (f"，{counts['unknown']} 项无法判定" if counts["unknown"] else "") + "。"}
    return {"verdict": "unverified", "title": "未发现异常，签名未核验",
            "summary": f"{counts['pass']} 项通过；未取得可核验的思考签名，模型真实性无法判定。"}


def finding_dict(finding: Finding) -> dict:
    check, result = CHECKS[finding.check], result_of(finding)
    wrong = finding.severity is not None
    return {
        "id": check.id, "number": NUMBERS[check.id], "dimension": check.dimension, "title": check.title,
        "result": result, "severity": finding.severity, "detail": finding.detail, "standard": check.standard,
        "method": check.method, "problem": check.problem if wrong else "", "advice": check.advice if wrong else "",
        "basis": finding.basis, "observed": finding.observed, "expected": finding.expected,
        "evidence": list(dict.fromkeys(finding.evidence)),
    }
