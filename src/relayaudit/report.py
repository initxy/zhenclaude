"""Human-readable terminal report. The JSON report is the serialized run
dict itself; this module only renders it for a screen."""

ICONS = {"pass": "✓", "anomaly": "✗", "unknown": "?"}
FAMILY_TITLES = {
    "purity": "纯度 purity",
    "counting": "计数 counting",
    "cache": "缓存 cache",
    "signature": "签名 signature",
    "stability": "缓存与稳定 stability",
    "channel": "渠道信号 channel",
}


def render(report: dict) -> str:
    lines = []
    score = report["score"]["reference_score"]
    if score is None:
        lines.append("reference score: not computable (every check unknown)")
    else:
        cap = report["score"]["hard_cap_applied"]
        suffix = f" (capped at {cap})" if cap is not None else ""
        lines.append(f"reference score: {score}/100{suffix}")
    lines.append(f"model: {report['model']}  "
                 f"target requests: {report['requests']['target']}/{report['requests']['cap']}  "
                 f"official requests: {report['requests']['official']}")
    lines.append("")
    for probe in report["probes"]:
        title = FAMILY_TITLES.get(probe["family"], probe["family"])
        if not probe["available"]:
            lines.append(f"[?] {title}: unavailable — {probe.get('unavailable_reason') or 'no evidence'}")
            continue
        lines.append(f"    {title}")
        for finding in probe["findings"]:
            icon = ICONS.get(finding["verdict"], "?")
            lines.append(f"  {icon} {finding['check']}: {finding['detail']}")
        lines.append("")
    lines.append(report["wording"])
    return "\n".join(lines)
