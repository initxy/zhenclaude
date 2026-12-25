"""Render the report dict for people: a terminal view and a Markdown view.
The JSON report is the dict itself."""

from .verdict import BASES

RESULT_NAMES = {"pass": "通过", "fail": "不通过", "warn": "警告", "gap": "不支持", "unknown": "无法判定", "info": "记录",
                "skipped": "未检测"}
MODE_NAMES = {"standard": "普通", "deep": "深度"}
PROBLEMS = ("fail", "warn", "gap")


def _meta(report: dict) -> list[str]:
    usage = report["usage"]
    rounds = report.get("rounds") or []
    round_text = f"，{len(rounds)} 轮" if rounds else ""
    lines = [f"接口：{report['target']['host']}", f"型号：{report['target']['model']}",
             f"模式：{MODE_NAMES[report['mode']]}检测{round_text}，{report['requests']['sent']} 次请求",
             f"用量：输入 {usage['input_tokens']:,}，输出 {usage['output_tokens']:,} token",
             f"时间：{report['finished_at']}"]
    reference = report.get("official_reference") or {}
    if reference.get("enabled"):
        counts = reference.get("counts") or []
        detail = f"官方计数对照：{len(counts)} 个请求" if counts else "官方计数对照：未取得数据"
        if reference.get("error"):
            detail += f"（{reference['error']}）"
        lines.append(detail)
    balance = report.get("balance_reconciliation")
    if balance:
        if balance.get("spent") is not None:
            lines.append(f"余额对账：检测前后差额 {balance['spent']:g} {balance.get('currency', 'units')}；{balance['note']}")
        else:
            lines.append(f"余额对账：{balance['note']}")
    return lines


def _rules(report: dict) -> str:
    rules = report["rules"]
    return f"判定标准：官方文档（{rules['documented']}）与实测基准（{rules['measured']}）。每项标注证据等级；经验规则只作线索。{report['notice']}"


def _trouble(report: dict) -> list[tuple[str, list[str]]]:
    """(what went wrong, how often and with which code; the lines below it)."""
    shown = []
    for t in report["trouble"]:
        if t["recovered"]:
            continue
        code = f"，状态码 {'、'.join(map(str, t['status']))}" if t["status"] else ""
        shown.append((f"{t['name']}（{t['count']} 次{code}）",
                      [t["means"], f"处理：{t['todo']}", *(f"返回原文：{said}" for said in t["said"])]))
    return shown


def _score(dimension: dict) -> str:
    counts = dimension["counts"]
    judged = sum(counts[k] for k in ("pass", "fail", "warn", "gap", "unknown"))
    return f"{counts['pass']}/{judged} 通过" if judged else RESULT_NAMES[dimension["status"]]


def _groups(report: dict) -> list[tuple[dict, list[dict], list[dict]]]:
    """(dimension, what ran, what did not)."""
    groups = []
    for dimension in report["dimensions"]:
        items = [f for f in report["findings"] if f["dimension"] == dimension["id"]]
        groups.append((dimension, [f for f in items if f["result"] != "skipped"], [f for f in items if f["result"] == "skipped"]))
    return groups


def _problems(report: dict) -> list[dict]:
    return sorted((f for f in report["findings"] if f["result"] in PROBLEMS), key=lambda f: PROBLEMS.index(f["result"]))


def render_text(report: dict) -> str:
    head = report["headline"]
    lines = [head["title"], head["summary"], "", *_meta(report), ""]
    for name, about in _trouble(report):
        lines += [f"! {name}", *(f"  {line}" for line in about), ""]
    for dimension, ran, left in _groups(report):
        lines.append(f"{dimension['number']}  {dimension['name']}（{_score(dimension)}）")
        for f in ran:
            evidence = f"  [{' '.join(f['evidence'])}]" if f["evidence"] else ""
            lines.append(f"  {f['number']:<4} {RESULT_NAMES[f['result']]}  {f['title']}（{BASES[f['basis']]}）：{f['detail']}{evidence}")
            if f["result"] in PROBLEMS:
                lines.append(f"       标准：{f['standard']}")
        if left:
            lines.append(f"       未检测：{'、'.join(f['title'] for f in left)}")
        lines.append("")
    lines.append(_rules(report))
    return "\n".join(lines)


def _cell(text: str) -> str:
    """Relay-controlled text goes into a table, so neutralise markup."""
    return " ".join(str(text).split()).replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace("`", "'")


def render_markdown(report: dict) -> str:
    head, problems = report["headline"], _problems(report)
    lines = [f"# {head['title']}", "", _cell(head["summary"]), "", *(f"- {_cell(m)}" for m in _meta(report)), ""]
    for name, about in _trouble(report):
        lines += [f"## 检测过程中的错误：{name}", "", *(f"- {_cell(line)}" for line in about), ""]
    if problems:
        lines += ["## 问题", "", "| 编号 | 结论 | 问题 | 实测 | 标准 | 证据 | 处理建议 |", "| --- | --- | --- | --- | --- | --- | --- |"]
        lines += [f"| {f['number']} | {RESULT_NAMES[f['result']]} | {f['problem']} | {_cell(f['detail'])} | {f['standard']} | {BASES[f['basis']]} | {f['advice']} |"
                  for f in problems]
        lines.append("")
    lines += ["## 检测明细", ""]
    for dimension, ran, left in _groups(report):
        lines += [f"### {dimension['number']} {dimension['name']}（{_score(dimension)}）", "",
                  "| 编号 | 检测项 | 结果 | 实测 | 标准 | 证据 | 请求 |", "| --- | --- | --- | --- | --- | --- | --- |"]
        lines += [f"| {f['number']} | {f['title']} | {RESULT_NAMES[f['result']]} | {_cell(f['detail'])} | {f['standard']} | "
                  f"{BASES[f['basis']]} | {' '.join(f['evidence'])} |" for f in [*ran, *left]]
        lines.append("")
    lines.append(f"> {_rules(report)}")
    return "\n".join(lines) + "\n"
