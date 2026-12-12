"""Reference score from public weights.

The score is a heuristic summary of this run only. Each family has a fixed
weight out of 100; a family earns its weight times its pass ratio among
decidable checks. A family with no decidable checks earns nothing and is
listed as unmeasured, so missing evidence never inflates the total. Any
hard-cap anomaly pins the total at or below its cap.
Weights live here, in the open, on purpose.
"""

from .verdict import Finding, ProbeResult, Verdict

FAMILY_WEIGHTS = {
    "purity": 25,
    "counting": 25,
    "signature": 25,
    "stability": 25,
}


def score(results: list[ProbeResult]) -> dict:
    findings: list[Finding] = [f for r in results for f in r.findings]
    by_family: dict[str, list[Finding]] = {}
    for finding in findings:
        by_family.setdefault(finding.family, []).append(finding)

    family_scores = {}
    hard_cap = None
    for family, weight in FAMILY_WEIGHTS.items():
        items = by_family.get(family, [])
        decidable = [f for f in items if f.verdict is not Verdict.UNKNOWN]
        if not decidable:
            family_scores[family] = {"score": 0.0, "weight": weight,
                                     "pass": 0, "anomaly": 0, "unknown": len(items),
                                     "unmeasured": True}
            continue
        passes = sum(1 for f in decidable if f.verdict is Verdict.PASS)
        family_scores[family] = {
            "score": round(weight * passes / len(decidable), 1),
            "weight": weight,
            "pass": passes,
            "anomaly": len(decidable) - passes,
            "unknown": len(items) - len(decidable),
            "unmeasured": False,
        }
        for finding in decidable:
            if finding.verdict is Verdict.ANOMALY and finding.hard_cap is not None:
                hard_cap = finding.hard_cap if hard_cap is None else min(hard_cap, finding.hard_cap)

    total = round(sum(v["score"] for v in family_scores.values()), 1)
    if hard_cap is not None:
        total = min(total, float(hard_cap))
    return {
        "reference_score": total,
        "hard_cap_applied": hard_cap,
        "families": family_scores,
        "note": "heuristic score for this run only; unmeasured families earn zero; evidence is the source of truth",
    }
