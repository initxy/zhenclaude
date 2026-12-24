"""Roll findings up into one verdict per dimension and one headline, in words
a person can read without knowing the API.

There is deliberately no total score. "The signature is forged" and "the
stream is buffered" do not belong on the same scale, and a number hides
which one happened. A missing feature is not fraud either: gaps are counted
apart and never decide the headline.
"""

from .catalog import CHECKS, DIMENSIONS
from .verdict import SEVERITIES, Finding, Verdict

SERIOUS = ("critical", "major")
GAPS = "features"


def gaps(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.verdict is Verdict.ANOMALY and CHECKS[f.check].dimension == GAPS]


def verified(findings: list[Finding]) -> bool:
    return any(f.check == "signature_genuine" and f.verdict is Verdict.PASS for f in findings)


def ranked(anomalies: list[Finding]) -> list[str]:
    """Each problem in plain words, worst first."""
    return [CHECKS[f.check].problem for f in sorted(anomalies, key=lambda f: SEVERITIES.index(f.severity))]


def problems(anomalies: list[Finding]) -> str:
    names = ranked(anomalies)
    return "、".join(names[:3]) + (f"，还有 {len(names) - 3} 个" if len(names) > 3 else "")


def in_brief(anomalies: list[Finding]) -> str:
    """Short enough for a tile."""
    names = ranked(anomalies)
    return "、".join(names) if len(names) < 3 else f"{names[0]}等 {len(names)} 项"


def dimension_summary(dimension: str, findings: list[Finding]) -> dict:
    items = [f for f in findings if CHECKS[f.check].dimension == dimension]
    counts = {v.value: sum(1 for f in items if f.verdict is v) for v in Verdict}
    anomalies = [f for f in items if f.verdict is Verdict.ANOMALY]
    if items and counts["skipped"] == len(items):
        status, text = "skipped", "这次没测"
    elif anomalies:
        serious = any(f.severity in SERIOUS for f in anomalies)
        status, text = "gaps" if dimension == GAPS else "anomaly" if serious else "minor", in_brief(anomalies)
    elif dimension == "authenticity" and counts["pass"] and not verified(items):
        status, text = "unknown", "没发现破绽，但没能请官方核对"
    elif counts["pass"]:
        status, text = "pass", "都能用" if dimension == GAPS else "没发现问题"
    elif counts["info"] and not counts["unknown"]:
        status, text = "info", next(f.detail for f in items if f.verdict is Verdict.INFO)
    else:
        status, text = "unknown", "看不出来"
    return {"status": status, "text": text, "counts": counts}


def dimensions(findings: list[Finding]) -> list[dict]:
    return [{"id": key, "name": name, "about": about, **dimension_summary(key, findings)}
            for key, name, about in DIMENSIONS]


def headline(findings: list[Finding], stopped: str | None = None, canned: bool = False) -> dict:
    missing = gaps(findings)
    anomalies = [f for f in findings if f.verdict is Verdict.ANOMALY and f not in missing]
    serious = [f for f in anomalies if f.severity in SERIOUS]
    genuine = verified(findings)
    cut = f"没有测完：{stopped}。" if stopped else ""
    if serious:
        return {"verdict": "anomaly", "title": f"发现 {len(serious)} 个问题", "summary": f"{problems(serious)}。{cut}"}
    if canned:
        return {"verdict": "unverified", "title": "没测成，它一直在自动回复",
                "summary": "问了几个不同的问题，回的都是同一句话，不像是模型在回答。这次看不出真假。"}
    small = f"{problems(anomalies)}。" if anomalies else ""
    if stopped:
        return {"verdict": "unverified", "title": "没有测完", "summary": f"{stopped}。{small or '测过的部分没发现问题。'}"}
    if anomalies:
        doubt = "" if genuine else "没能请官方核对签名，模型真假还不能肯定。"
        return {"verdict": "minor", "title": f"有 {len(anomalies)} 个小毛病", "summary": f"{small}{doubt}"}
    if genuine:
        return {"verdict": "clean", "title": "没发现问题", "summary": "官方认可它的签名，其他也都正常。"}
    return {"verdict": "unverified", "title": "没发现问题，但不能打包票",
            "summary": "没能请官方核对签名，模型真假还不能完全肯定。"}
