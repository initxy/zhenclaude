"""Opt-in repeated finite-choice samples.

The result is a distribution, not a model-name verdict. Without a reference
distribution collected on the official endpoint it can show instability and
differences between keys or rounds, but cannot establish which model answered.
"""

import re
from collections import Counter

from ..verdict import info, unknown
from . import Context

QUESTIONS = (
    ("Choose the closest meaning of 'rapid': A slow B quick C heavy D quiet.", ("A", "B", "C", "D")),
    ("Choose the number that is prime: A 21 B 25 C 29 D 33.", ("A", "B", "C", "D")),
    ("Choose the correct completion: 'The parcel ___ arrived.' A have B has C are D be.", ("A", "B", "C", "D")),
    ("Choose the largest value: A 0.4 B 0.39 C 0.41 D 0.409.", ("A", "B", "C", "D")),
    ("Choose the word with three syllables: A box B table C computer D red.", ("A", "B", "C", "D")),
    ("Choose the valid JSON value: A {a:1} B {'a':1} C {\"a\":1} D {\"a\":}.", ("A", "B", "C", "D")),
)


def run(ctx: Context):
    samples = ctx.cfg.fingerprint_samples
    if not samples:
        return
    distributions = []
    evidence = []
    failures = 0
    for number, (question, choices) in enumerate(QUESTIONS, 1):
        counts = Counter()
        for _ in range(samples):
            reply = ctx.target.messages(ctx.body(question, max_tokens=32, effort=None),
                                        f"行为指纹 · 第 {number} 题", repeat_sample=True)
            evidence.append(reply.exchange)
            if not reply.ok:
                failures += 1
                continue
            match = re.search(r"\b([A-D])\b", reply.text.upper())
            counts[match.group(1) if match else "invalid"] += 1
        distributions.append({"question": number, "counts": dict(counts), "samples": samples})
    observed = {"questions": len(QUESTIONS), "samples_per_question": samples,
                "distributions": distributions, "failed_requests": failures}
    if failures == len(QUESTIONS) * samples:
        yield unknown("behavior_fingerprint", "全部重复采样请求均未成功", evidence=evidence,
                      observed=observed, basis="heuristic")
        return
    stable = sum(1 for row in distributions if max(row["counts"].values(), default=0) == samples)
    yield info("behavior_fingerprint",
               f"{len(QUESTIONS)} 组题各采样 {samples} 次；{stable} 组答案完全稳定，{failures} 次请求失败。"
               "仅记录选择分布，没有官方参考分布时不能判定具体型号",
               evidence=evidence, observed=observed, expected={"reference_distribution": "optional"},
               basis="heuristic")
