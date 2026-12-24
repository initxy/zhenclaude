"""Render the report dict for people: a terminal view and a Markdown view.
The JSON report is the dict itself."""

VERDICT_NAMES = {"pass": "正常", "anomaly": "有问题", "unknown": "看不出来", "info": "仅记录", "skipped": "没测"}
SEVERITY_NAMES = {"critical": "严重", "major": "明显", "minor": "轻微"}
ICONS = {"pass": "✓", "anomaly": "✗", "unknown": "?", "info": "·", "skipped": "-"}
MODE_NAMES = {"standard": "普通", "deep": "深度"}


def is_gap(finding: dict) -> bool:
    return finding["dimension"] == "features" and finding["verdict"] == "anomaly"


def _meta(report: dict) -> list[str]:
    usage, requests = report["usage"], report["requests"]
    return [
        f"接口 {report['target']['host']}    模型 {report['target']['model']}    {MODE_NAMES[report['mode']]}检测",
        f"{'有' if report['official_comparison'] else '没有'}官方核对    发了 {requests['target']} 次请求    "
        f"用掉 token：输入 {usage['input_tokens']}，输出 {usage['output_tokens']}",
    ]


def _calibration(report: dict) -> str | None:
    rules = report["rules"]
    if rules["calibrated"]:
        return None
    return f"判断标准来自官方文档（{rules['recorded']}），还没有用真实的官方接口校准过，可能有误判。"


def render_text(report: dict) -> str:
    head = report["headline"]
    lines = [head["title"], head["summary"], "", *_meta(report), ""]
    for dimension in report["dimensions"]:
        items = [f for f in report["findings"] if f["dimension"] == dimension["id"]]
        lines.append(f"【{dimension['name']}】{dimension['text']}")
        for f in items:
            if f["verdict"] == "skipped":
                continue
            severity = "[用不了] " if is_gap(f) else f"[{SEVERITY_NAMES[f['severity']]}] " if f["severity"] else ""
            evidence = f"  请求 {' '.join(f['evidence'])}" if f["evidence"] else ""
            lines.append(f"  {ICONS[f['verdict']]} {f['title']}：{severity}{f['detail']}{evidence}")
        skipped = [f["title"] for f in items if f["verdict"] == "skipped"]
        if skipped:
            lines.append(f"  - 没测：{'、'.join(skipped)}")
        lines.append("")
    lines += [note for note in (_calibration(report), report["notice"]) if note]
    return "\n".join(lines)


def _cell(text: str) -> str:
    """Relay-controlled text goes into a table, so neutralise markup."""
    return " ".join(str(text).split()).replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace("`", "'")


def render_markdown(report: dict) -> str:
    head, anomalies = report["headline"], [f for f in report["findings"]
                                             if f["verdict"] == "anomaly" and not is_gap(f)]
    missing = [f for f in report["findings"] if is_gap(f)]
    lines = [f"# {head['title']}", "", _cell(head["summary"]), "", *(f"- {_cell(m)}" for m in _meta(report)),
             f"- 完成时间 {report['finished_at']}", ""]
    if anomalies:
        lines += ["## 问题", ""]
        for f in anomalies:
            lines += [f"### {f['problem']}（{SEVERITY_NAMES[f['severity']]}）", "", _cell(f["detail"]), "",
                      f"- 依据：{f['basis_name']}", f"- 对应的请求：{'、'.join(f['evidence']) or '无'}",
                      f"- 建议：{f['advice']}", ""]
    if missing:
        lines += ["## 用不了的官方功能", "", *(f"- {f['problem']}：{_cell(f['detail'])}" for f in missing), ""]
    lines += ["## 全部项目", "", "| 分类 | 项目 | 结果 | 说明 |", "| --- | --- | --- | --- |"]
    names = {d["id"]: d["name"] for d in report["dimensions"]}
    lines += [f"| {names[f['dimension']]} | {f['title']} | {'用不了' if is_gap(f) else VERDICT_NAMES[f['verdict']]} | {_cell(f['detail'])} |"
              for f in report["findings"]]
    lines += ["", *(f"> {note}" for note in (_calibration(report), report["notice"]) if note)]
    return "\n".join(lines) + "\n"
