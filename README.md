# zhenclaude

Claude API 中转检测工具。从接口外部核验一个中转的模型真实性、内容完整性、用量计量与协议兼容性，逐项给出实测值、判定标准与原始请求记录。

纯 Python 标准库，无第三方依赖。可作为命令行工具（`relay-audit`）使用，也可作为库集成。网页版：<https://zhenclaude.com>。

> **预览版。** 判定标准来自 Anthropic 公开文档与两个真实接口的实测数据，未在官方 API 上逐项验证，个别结论可能存在误差。

## 使用

```bash
git clone https://github.com/initxy/zhenclaude && cd zhenclaude
pip install -e .

export RELAYAUDIT_TARGET_KEY=sk-...            # 中转的 API Key，建议使用可随时吊销的 Key
relay-audit --base-url https://relay.example --model claude-opus-5-6

relay-audit --base-url https://relay.example --mode deep               # 深度检测
relay-audit --base-url https://relay.example --format markdown --out report.md
relay-audit --base-url https://relay.example --format json --out report.json
```

接口地址结尾是否带 `/v1` 或 `/v1/messages` 均可。`--fail-on-anomaly` 在存在不通过项时以退出码 1 结束，可用于 CI。检测只需要中转的 Key，不访问其他接口。

## 检测项目

- **普通**（默认）：26 项，约 16 次请求。
- **深度**（`--mode deep`）：33 项，约 25 次请求，增加多轮对话、长上下文（约 6.5 万 token）与扩展能力。

| 类别 | 普通 / 深度 | 检测项 |
| --- | --- | --- |
| 模型真实性 | 8 / 8 | 思考签名校验、签名与会话绑定、跨型号签名核验、响应模型名、消息 ID 格式、未知型号处理、型号专属约束、身份自述 |
| 内容完整性 | 4 / 6 | 隐藏提示词、系统提示词透传、多轮历史、长上下文、响应复用、广告植入 |
| 用量与缓存 | 5 / 6 | 输入计量、输出计量、未请求的缓存、缓存时长、缓存命中、多轮缓存命中 |
| 协议兼容性 | 6 / 7 | 流式事件、流式实时性、工具调用、思考块回传、输出长度限制、思考强度参数、错误响应格式 |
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
- **系统提示词位置。** 官方缓存分为工具、系统提示词、消息三层，变更 `tool_choice` 只使消息层失效。若系统提示词的缓存随之失效，说明它已被移出 system 层。

## 请求策略

- 逐个发送，间隔不少于 1 秒，不并发。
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

- 结果仅反映单次检测。按比例或间歇替换型号时可能漏检。
- 无法观测中转后台的实际扣费与对话留存，仅能核对接口返回的用量。
- 输入计量目前只适用于采用新分词器的型号（Opus 4.7 及以后、Sonnet 5 及以后、Fable 5 及以后），其余型号标记为未检测。
- 跨型号签名核验只适用于文档写明读取规则的型号；被替换为读取规则相同的型号时无法识别。
- 系统提示词位置依赖缓存判断，中转不支持缓存或改写缓存标记时无法判定。
- 不覆盖并发能力、文件上传、批量接口、fast mode、20 万 token 以上的上下文，也不评估模型能力。
- 检测代码公开，中转可针对性规避。问法、随机值与顺序每次不同；可用 `--prompts` 加载私有题库（格式见 `src/relayaudit/prompts.py`）。

## 作为库使用

```python
from relayaudit.config import build
from relayaudit.runner import run_audit

cfg = build("https://relay.example", key, "claude-opus-5-6",
            block_private=True)      # 地址来自不受信任的用户时必须开启，拦截内网与本机地址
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

An evidence-first audit of Claude API relays: authenticity, content integrity, usage and caching, and protocol fidelity. Every item shows the measured value beside its standard and links to the raw request and response behind it; there is deliberately no total score. Only the relay's own key is needed. Standard library only. Report text is in Chinese; check ids, results and the JSON schema are stable English identifiers. The rules come from Anthropic's documentation and from measurements on two live endpoints; they have not been verified item by item against the official API.

## License

AGPL-3.0，见 [LICENSE](LICENSE)。
