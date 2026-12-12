# relay-audit

Evidence-first audit of an Anthropic Messages relay: prompt injection, token
accounting, thinking-block binding and stream integrity, each item backed by
the raw request and response that produced it.

## 中文

relay-audit 是一个零依赖 Python CLI，给任意 Anthropic `/v1/messages` 中转做体检：
前置注入、token 计数、思考块签名绑定、流式完整性逐项给证据，而不是一个无法复核的分数。

- 只代表**本次测试范围内未发现**异常，不存在「100% 真」「绝对 0 注入」这类结论。
- 官方 Console key 可选。没有它，签名回放无法运行（这是服务端校验，静态参考值替代不了），
  计数项使用仓库内置的快照基准，报告中会标注证据等级。
- key 只存在内存里，不入库、不上传、不进日志；所有输出先脱敏。
- 被测请求每轮最多 15 个，串行，带总超时。

### 用法

```bash
python -m pip install -e .
export RELAYAUDIT_TARGET_KEY=sk-...
relay-audit --base-url https://relay.example --model claude-opus-5-5
relay-audit --base-url https://relay.example --json > report.json
# 官方 key（可选）：--official-key、环境变量 RELAYAUDIT_OFFICIAL_KEY，
# 或 ~/.config/relay-audit/official-key（权限必须 600）
```

## English

A dependency-free Python CLI that audits any Anthropic `/v1/messages` relay
and shows the evidence behind every verdict.

- A pass means "nothing anomalous found in this run"; the tool never claims
  a relay is absolutely authentic or zero-injection.
- An official Console key is optional. Without it the signature replay cannot
  run (it is server-side verification, no static table can substitute), and
  the counting probes use the in-repo snapshot baseline marked as such.
- Keys stay in memory: no database, no upload, no logs; every output is
  redacted first.
- At most 15 serialized requests to the endpoint under test per run, with an
  overall deadline.

### Usage

```bash
python -m pip install -e .
export RELAYAUDIT_TARGET_KEY=sk-...
relay-audit --base-url https://relay.example --model claude-opus-5-5
relay-audit --base-url https://relay.example --json > report.json
# Optional official key: --official-key, $RELAYAUDIT_OFFICIAL_KEY,
# or ~/.config/relay-audit/official-key (mode 600 required).
```

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## License

AGPL-3.0, see [LICENSE](LICENSE).
