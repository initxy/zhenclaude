"""Tokenizer families checked against the official count_tokens endpoint.

Six ordinary-text families are sent to the relay and independently counted by
the official API. This is opt-in because it spends six relay requests and six
official counting requests.
"""

from ..verdict import anomaly, passed, unknown
from . import Context

SAMPLES = {
    "english": "The warehouse team records each parcel in the delivery ledger and checks the stock before noon. ",
    "chinese": "仓库管理员每天核对包裹编号、库存数量和配送状态，并把异常情况记录在交接表中。",
    "code": "def summarize(rows):\n    total = sum(row['quantity'] for row in rows)\n    return {'rows': len(rows), 'total': total}\n",
    "digits": "48291 73026 19485 60273 81540 26739 59108 37462 ",
    "emoji": "📦 🚚 ✅ 📋 🏷️ 🔎 📍 🗂️ ",
    "urls": "https://docs.example.test/delivery/orders?status=sent&page=2 ",
}


def run(ctx: Context):
    if not ctx.cfg.official_key:
        return
    # Imported lazily so ordinary runs never construct an official client.
    from ..official import count_one

    client = ctx.shared.get("official_client")
    rows, evidence, errors = [], [], []
    for name, text in SAMPLES.items():
        repeat = 18 if name not in ("code", "urls") else 12
        marker = ctx.token("TXT-", 6)
        content = f"Audit reference {marker}.\n" + text * repeat
        body = ctx.body(content, max_tokens=32, effort=None)
        reply = ctx.target.messages(body, f"分词器对照 · {name}", repeat_sample=True)
        evidence.append(reply.exchange)
        if not reply.ok or not reply.total_input:
            errors.append(f"{name}：{reply.why() or '缺少 usage'}")
            continue
        expected, error = count_one(ctx.cfg, client, body)
        if error:
            errors.append(error)
            break
        deviation = (reply.total_input - expected) / expected
        rows.append({"family": name, "reported": reply.total_input, "official": expected,
                     "deviation_percent": round(100 * deviation, 1), "evidence": reply.exchange})
    ctx.shared.setdefault("official_reference", {})["families"] = rows
    kw = dict(evidence=evidence, basis="official", observed={"families": rows, "errors": errors},
              expected={"max_abs_deviation_percent": 10})
    if not rows:
        yield unknown("tokenizer_families", "没有完成官方分词对照（" + "；".join(errors[:2]) + "）", **kw)
        return
    bad = [row for row in rows if abs(row["deviation_percent"]) > 10]
    if bad:
        detail = "；".join(f"{r['family']} {r['deviation_percent']:+.1f}%" for r in bad)
        positive = any(r["deviation_percent"] > 0 for r in bad)
        yield anomaly("tokenizer_families", "major" if positive else "minor",
                      f"{len(bad)}/{len(rows)} 类文本偏离官方计数超过 10%：{detail}", **kw)
    elif errors:
        yield unknown("tokenizer_families", f"已完成的 {len(rows)} 类一致，其余未完成：{'；'.join(errors[:2])}", **kw)
    else:
        yield passed("tokenizer_families", f"英文、中文、代码、数字、emoji、URL 共 {len(rows)} 类均在 10% 容差内", **kw)
