# zhenclaude

Claude API 中转检测工具。从接口外部核验一个中转的模型真实性、内容完整性、用量计量与协议兼容性，逐项给出实测值、判定标准与原始请求记录。

纯 Python 标准库，无第三方依赖。可作为命令行工具（`relay-audit`）使用，也可作为库集成。网页版：<https://zhenclaude.com>。

> **预览版。** 基础判定参考 Anthropic 公开文档与两个真实接口的实测数据，尚未在官方 API 上逐项验证。提供官方 Key 时可启用 `count_tokens` 对照；报告逐项标注证据等级。

## 使用

```bash
git clone https://github.com/initxy/zhenclaude && cd zhenclaude
pip install -e .

export RELAYAUDIT_TARGET_KEY=sk-...            # 中转的 API Key，建议使用可随时吊销的 Key
relay-audit --base-url https://relay.example --model claude-opus-5-6

relay-audit --base-url https://relay.example --mode deep               # 深度检测
relay-audit --base-url https://relay.example --context-tokens 200000 --mode deep
relay-audit --base-url https://relay.example --repeat 3 --repeat-delay 300
relay-audit --base-url https://relay.example --fingerprint 3           # 可选行为采样
relay-audit --base-url https://relay.example --security                # 可选内容安全，先阅读下文
relay-audit --base-url https://relay.example --format markdown --out report.md
relay-audit --base-url https://relay.example --format json --out report.json

# 可选：官方 count_tokens 对照（只调用官方计数接口，Key 不会发给中转）
export RELAYAUDIT_OFFICIAL_KEY=sk-ant-...
relay-audit --base-url https://relay.example --official-key-env RELAYAUDIT_OFFICIAL_KEY

# 可选：第二个中转 Key，用于双 Key 与缓存隔离对照
export RELAYAUDIT_OTHER_KEY=sk-...
relay-audit --base-url https://relay.example --other-key-env RELAYAUDIT_OTHER_KEY

# 可选：人工填写检测前后余额，只作对账线索
relay-audit --base-url https://relay.example --balance-before 100 --balance-after 99.2 --balance-currency CNY
```

接口地址结尾是否带 `/v1` 或 `/v1/messages` 均可。`--fail-on-anomaly` 在存在不通过项时以退出码 1 结束，可用于 CI。检测只需要中转的 Key，不访问其他接口；官方计数、第二 Key 与余额对账均为显式可选项。

## 检测项目

- **普通**（默认）：31 项，约 22 次请求。
- **深度**（`--mode deep`）：39 项，约 31 次请求，增加多轮对话、长上下文、质量金丝雀与扩展能力。
- **可选**：内容安全 4 项、行为指纹 1 项、官方分词 1 项、双 Key 对照 3 项；默认全部关闭，报告中标记为未检测。

| 类别 | 普通 / 深度 | 检测项 |
| --- | --- | --- |
| 模型真实性 | 8 / 8 | 思考签名校验、签名与会话绑定、跨型号签名核验、响应模型名、消息 ID 格式、未知型号处理、型号专属约束、身份自述 |
| 内容完整性 | 4 / 6 | 隐藏提示词、系统提示词透传、多轮历史、长上下文、响应复用、广告植入 |
| 用量与缓存 | 5 / 6 | 输入计量、输出计量、未请求的缓存、缓存时长、缓存命中、多轮缓存命中 |
| 协议兼容性 | 11 / 13 | 流式事件、流式/非流式一致性、流式实时性、工具调用、并行工具、禁用工具、思考块回传、输出长度、停止序列、结构化输出、质量金丝雀、思考强度、错误响应 |
| 扩展能力 | 0 / 3 | 图片输入、PDF 输入、联网搜索 |
| 性能与稳定性 | 3 / 3 | 首字节延迟、输出速度、请求成功率 |

| 结果 | 含义 |
| --- | --- |
| 通过 / 不通过 | 实测值符合 / 明确违反判定标准 |
| 警告 | 影响较小，或存在其他合理解释 |
| 不支持 | 中转未提供该扩展能力，不影响总结论 |
| 无法判定 | 证据不足，不计入通过 |
| 记录 / 未检测 | 仅记录数值 / 该模式不包含、型号不适用或检测提前结束 |

不设总分：签名伪造与流式缓冲不在同一尺度上，分数会掩盖具体问题。

### 主要方法

- **思考签名。** 取一段带签名的思考块，分别改动签名、改动前文、交给文档中无法读取它的另一型号，再核对上游的反应。伪造或复用的签名无法同时通过三项。
- **隐藏提示词。** 同一段文字发送 1 份与 4 份，由差值得出单份用量，剩余部分即固定开销。正常为 4–15 token。
- **输入计量。** 发送格式固定的长文本，其每字符 token 数恒定，与实测基准（`src/relayaudit/baselines.py`）比较。
- **系统提示词位置。** 官方缓存分为工具、系统提示词、消息三层，变更 `tool_choice` 只使消息层失效。若系统提示词的缓存随之失效，且输入用量同时明显不足，才判断它可能被移动、删除或截断；模型单纯没有执行软性编号指令时记为无法判定。
- **证据分级。** 每项结果标注“官方文档 / 官方实测 / 实测基准 / 直接观测 / 经验规则”。身份自述、广告、自动缓存与 1 小时 TTL 单独出现时只作警告；有独立强证据时才升级。

### 可选模式与请求成本

| 选项 | 额外请求 | 说明 |
| --- | --- | --- |
| `--security` | 3 次中转请求，错误扫描不增加请求 | 检查随机标记的提示词提取、文档间接注入、工具结果注入和错误信息泄露。不使用越狱、不索要推理过程、不执行真实工具、不建立外带监听；仍可能触发拒绝或风控，因此默认关闭，安全项的拒绝不会中止整轮检测 |
| `--fingerprint N` | `6 × N` | 6 道有限选择题重复采样，只记录分布。没有官方参考分布时不给出具体型号结论，也不会因相同回答误判为固定内容 |
| `--official-key-env VAR` | 6 次中转 + 最多 8 次官方计数 | 对英文、中文、代码、数字、emoji、URL 做 `count_tokens` 对照，并复核最多 2 个已有长文本请求。**这会把对应测试内容发送给 Anthropic 官方**；官方 Key 只用于 `api.anthropic.com`，不会出现在中转请求或报告中 |
| `--other-key-env VAR` | 3 次中转请求 | 比较两个 Key 的响应型号、输入计量，并用同一唯一前缀检查缓存隔离。B 命中也可能只是共享上游账号或组织缓存，不能单独认定违规 |
| `--repeat N` | 整轮请求 × N，轮间默认等待 60 秒 | 每轮使用不同随机种子，报告保留每项最差结论与出现轮次；中断、Key 失效或固定回复后不再继续下一轮 |
| `--context-tokens N` | 深度模式 1 次长请求 | 默认 65,000，允许 1,000–1,000,000。数值越大，输入费用、超时和上下文超限风险越高；超过模型或窗口能力时只记为兼容性问题，不直接认定中继截断 |
| `--balance-before/after` | 0 | 手动余额对账，需同时提供两侧数值。检测期间的其他消费、退款和汇率变化都会影响差额 |

不提供并发模式，也不做开环负载或压力测试。重复采样、多轮检测与大上下文都会增加调用量，应按 Key 和账号池的承受能力显式开启。

## 请求策略

- 逐个发送，默认间隔不少于 1 秒，不并发；可用 `--pace 5` 调大间隔，用 `--max-requests N` 设置每轮硬上限（含重试与第二 Key）。
- 遇到限流或过载时间隔加倍，先等待 10 秒，仍失败则等待一分钟；中转给出 `retry-after` 时以其为准，超过 1 分钟则终止。
- 连续失败 3 次或累计 5 次即终止；Key 中途失效、上游拒绝回答 2 次、不同问题得到同一固定回复时同样终止，报告注明未完成的项目。
- 有意构造的错误请求：普通 3 次，深度 4 次（不存在的型号、不支持的参数取值、改动后的签名）。

以上措施用于降低影响，无法保证上游的判定。

请求内容均为日常问题：包裹查询、数学题、库存汇总。不要求模型原样返回内容，不询问系统提示词与推理过程，不涉及敏感话题；测试会扫描一次深度检测发出的全部内容。

## 错误识别

检测无法完成时，报告标题给出原因，并附处理建议、状态码与中转返回的原文。

| 识别结果 | 常见状态码 |
| --- | --- |
| 触发限流、上游过载 | 429、529 |
| API Key 无效、余额不足、无访问权限、仅限指定客户端、被防护页拦截 | 401、402、403 |
| 请求被拒绝、接口或型号不存在、请求体过大 | 400、404、413 |
| 无可用渠道、服务端错误、网关无响应 | 500、502、503、504、52x |
| 接口被重定向 | 301、302 |
| 非 Claude 接口格式、响应为空、固定内容回复 | 200 |
| 连接失败、响应超时、域名解析失败、证书校验失败 | 无 |

判断以返回内容为准，状态码为辅：部分中转以 403 表示余额不足，或将 429 封装在 200 响应内。

## 已知局限

- 结果反映各次请求，不能证明所有流量均经过相同上游；`--repeat` 和双 Key 只能提高发现概率，不能排除按时间、账号、长请求或审计特征规避。
- 无法观测中转后台的实际扣费与对话留存。余额差是外部线索，中转自报 usage 与官方计数一致也不等于后台账单完全一致。
- 输入计量的默认基准只适用于采用新分词器的型号（Opus 4.7 及以后、Sonnet 5 及以后、Fable 5 及以后）；其他型号可通过官方 `count_tokens` 对照检测。
- 跨型号签名核验只适用于文档写明读取规则的型号；被替换为读取规则相同的型号时无法识别。
- 系统提示词位置依赖缓存与输入用量判断；中转不支持缓存、改写缓存标记或模型未遵循软性指令时可能无法判定。
- 单次质量金丝雀只覆盖一道乘法和一道余数题，不能证明模型能力没有整体下降；行为指纹没有官方参考分布时也不能识别具体型号。
- 安全模式只覆盖低影响提示词提取、两类注入和错误泄露，不等于完整红队、数据外带或 Agent 安全审计。
- 不覆盖并发能力、文件上传、批量接口、fast mode，也不评估完整模型能力；长上下文可配置到 100 万 token，但高目标可能本身就超过被测型号能力。
- 检测代码公开，中转可针对性规避。问法、随机值与顺序每次不同；可用 `--prompts` 加载私有题库（格式见 `src/relayaudit/prompts.py`）。

## 作为库使用

```python
from relayaudit.config import build
from relayaudit.runner import run_audit

cfg = build("https://relay.example", key, "claude-opus-5-6",
            block_private=True,      # 地址来自不受信任的用户时必须开启，拦截内网与本机地址
            security=False,          # 显式开启低影响内容安全测试
            fingerprint_samples=0,   # 0 关闭；或设为 1–10
            repeat=1, context_tokens=65_000)
report = run_audit(cfg, on_progress=print)
```

`report` 为普通 dict，格式见 [docs/report-v2.schema.json](docs/report-v2.schema.json)。Key 仅保存在内存中，写入报告前已脱敏。

## 开发

```bash
PYTHONPATH=src:tests python -m unittest discover -s tests

# 本地模拟中转，无需真实 Key
PYTHONPATH=src python -m relayaudit.sim --port 8901 --preset messy
RELAYAUDIT_TARGET_KEY=sk-anything PYTHONPATH=src python -m relayaudit --base-url http://127.0.0.1:8901
```

模拟器按官方文档的规则计量 token、处理缓存与签名，各类问题由中转层注入（`honest`、`injected`、`swapped`、`forged`、`pooled`、`messy`）。它只用于验证判定逻辑，不代表真实接口的表现。

新增检测项：在 `catalog.py` 登记，在 `probes/` 中实现，并补充两个测试，分别证明正常中转不误报、对应问题能够检出。

## English

An evidence-first audit of Claude API relays: authenticity, content integrity, usage and caching, and protocol fidelity. Every item shows the measured value beside its standard, evidence strength and links to the raw request and response behind it; there is deliberately no total score. Only the relay's own key is needed for the default run. Standard mode has 31 checks and about 22 sequential requests; deep mode has 39 checks and about 31 requests. Optional, explicitly enabled modes add low-impact content-safety probes, repeated finite-choice behavior samples, six-family official `count_tokens` comparisons, a second-key/cache-isolation comparison, multiple rounds and manual balance reconciliation. There is no concurrency or load-testing mode. The tool uses only the Python standard library. Report text is in Chinese; check ids, results and the JSON schema are stable English identifiers. Rules come from Anthropic's documentation and measurements on two live endpoints; they have not been verified item by item against the official API, and an official reference is available only when the user supplies a separate key.

## License

AGPL-3.0，见 [LICENSE](LICENSE)。
