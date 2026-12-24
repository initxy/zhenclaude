# zhenclaude

检测 Claude API 中转有没有掺水：模型是不是真的、有没有偷偷加内容、token 算得对不对、平时要用的功能正不正常。每个结论都能查到当时发了什么、返回了什么。

纯 Python 标准库，没有第三方依赖。可以当命令行工具用（命令叫 `relay-audit`），也可以作为库接到自己的服务里。不想装就用网页版：<https://zhenclaude.com>。

> **预览版。** 判断标准来自 Anthropic 官方文档，用本地模拟器验证过，**还没有用真实的官方接口试过**。报告里会注明这一点。

## 使用

```bash
git clone https://github.com/initxy/zhenclaude && cd zhenclaude
pip install -e .

export RELAYAUDIT_TARGET_KEY=sk-...            # 中转的 Key，建议用随时能删的测试 Key
relay-audit --base-url https://relay.example --model claude-opus-5-6

relay-audit --base-url https://relay.example --mode deep               # 深度检测，要跑几分钟
relay-audit --base-url https://relay.example --format markdown --out report.md
relay-audit --base-url https://relay.example --format json --out report.json
```

接口地址可以直接粘贴，结尾带不带 `/v1` 或 `/v1/messages` 都行。`--fail-on-anomaly` 会在发现明显问题时以退出码 1 结束，可以放进 CI。

### 官方 Key（可选，强烈建议）

有了官方 Console Key，才能请官方核对签名和 token 数，这是最可靠的证据。没有它，5 项测不了，结论最多是“没发现问题，但不能打包票”。

按顺序读取：`--official-key`、环境变量 `RELAYAUDIT_OFFICIAL_KEY`、文件 `~/.config/relay-audit/official-key`（权限必须是 600）。普通检测会向官方接口发 4 到 8 个很短的请求，深度检测发 5 到 19 个。

## 检测什么

- **普通**（默认）：22 项，约 15 次请求。想知道有没有掺水，这个就够。
- **深度**（`--mode deep`）：30 项，约 30 次请求。多了抽查 5 次、连续聊天、5 万 token 的长文章，以及图片、PDF、联网搜索。

| 分类 | 普通 / 深度 | 看什么 |
| --- | --- | --- |
| 模型真假 | 7 / 8 | 官方认不认它的签名，签名出自哪个型号，是不是现做的；编一个假模型名会不会照样回答；型号特有的反应；问它是谁 |
| 偷加内容 | 3 / 3 | 同一句话发一遍、再重复 4 遍发一次，固定多出来的就是偷加的；对话有没有被改；回答里有没有夹广告 |
| 用量计费 | 4 / 5 | 输入、输出 token 对不对；有没有乱算缓存；缓存省不省钱 |
| 日常使用 | 6 / 9 | 边写边显示、调用工具、接着聊、旧回答、系统提示词、长度限制；深度再加思考强度、记忆、长文章 |
| 官方功能 | 0 / 3 | 看图、读 PDF、联网搜索 |
| 速度稳定 | 2 / 2 | 多久开始回答、每秒写多少、出错几次，只做记录 |

没有官方 Key 时是 18 / 25 项，深度约 25 次请求。

结果有五种：**正常**、**有问题**（轻的叫小毛病）、**看不出来**（证据不够）、**仅记录**、**没测**。“官方功能”里的问题显示为**用不了**：功能少不等于造假，不影响总结论。

几条判断规则：

- **说用不了，要有对照。** 功能失败后，同样的请求再发一次官方接口。官方也不行，就不算中转的问题。
- **抽查 5 次只能说 5 次的话。** 都对也不写“没有掺水”。
- **系统提示词有没有被挪走，看缓存，不问模型。** 有的中转会把它塞进用户的第一句话里，模型照样听话，光看回答看不出来。官方的缓存分三层：工具、系统提示词、对话。换一下 `tool_choice` 或者多带一张图，只有“对话”那层失效。系统提示词的缓存也跟着没了，就说明它不在原位。换设置后连着 3 次都没用上缓存、不换就用得上，才会下结论；没有官方 Key 当场对照时，只算小毛病。

## 不给中转添麻烦

- 请求一个一个发，上一个回完隔 1 秒再发下一个，从不同时发。
- 碰到限流就把间隔加倍，中转要求等多久就等多久；要等 30 秒以上，直接停。
- 连着 3 次限流、超时或服务器出错，或者一共 5 次，就停。
- 中途 Key 被停用，停；官方的安全检查拒绝 2 次，也停。报告会写明没测完。
- 问 3 个不同的问题，回的都是同一句话，说明没有真的去问模型，停。这种回答不拿来判对错，结论是“没测成”。
- 故意写错的请求只有 3 次：假模型名、这个型号不支持的设置、改坏的签名。

这些只能减少影响，不能保证上游怎么判断。

## 怎么提问

发给模型的都是平常会问的话：客户问包裹到了没有、一道数学作业题、查一张工单。证据从自然的回答里找。

不发 hi 这类招呼：不少中转会自己回一句，根本没去问模型，算出来的数没有意义。每个问题都带随机编号，答不上编号的回答不算数。

- 不要求“只回复某某”“原样返回”，不问系统提示词，不问推理过程，也不收集思考内容。这类要求容易被拒绝，也容易被误认成在套取或蒸馏。
- 不碰医疗、攻击一类话题。
- 自动测试会把一次深度检测发出的全部内容过一遍，出现这类说法就不通过。

## 已知边界

- 结果只代表这一次检测。偶尔才动一次手脚的中转可能漏掉。
- 不检测：同时发很多请求时稳不稳、文件上传、批量接口、快速模式（fast mode）、20 万 token 以上的上下文，也不考模型的知识和智力。
- 只看得到接口返回的用量，看不到中转后台实际扣了多少余额。
- 检测代码是公开的，中转可以研究它。问法、随机值和先后顺序每次都不同；需要更隐蔽时用 `--prompts` 加载自己的私有题库（格式见 `src/relayaudit/prompts.py`）。
- Opus 5.6、Sonnet 5.5 / 5.6、Haiku 5.5、Fable 5.2 的思考内容只有生成它的账号能读，官方能核对签名，但核对不了对话，“对话有没有被改”会是“看不出来”。签名是不是现场生成的由中转这一侧来核对，不受影响。
- “签名出自哪个型号”只在官方文档写明了谁能读谁的型号上测，而且认不出换成同样只有自己账号能读的型号（例如用 Sonnet 5.5 冒充 Opus 5.6）。
- 系统提示词的位置，只有中转的缓存正常时才查得出来；完全不缓存、每次都换账号，或者自己改写过缓存标记的，会写“看不出来”。
- 没有官方 Key 时，偷加内容靠算：一条消息除了文字本身，只该多出 7 到 12 个 token（来源写在 `src/relayaudit/baselines.py`）。偷加不到 10 个 token 的看不出来。

## 作为库使用

```python
from relayaudit.config import build
from relayaudit.runner import run_audit

cfg = build("https://relay.example", key, "claude-opus-5-6", official_key=official_key,
            block_private=True)      # 地址来自陌生人时务必打开，拦截内网和本机地址
report = run_audit(cfg, on_progress=print)
```

`report` 是普通 dict，格式见 [docs/report-v1.schema.json](docs/report-v1.schema.json)。Key 只在内存里，写进报告之前会先脱敏。

## 开发

```bash
PYTHONPATH=src:tests python -m unittest discover -s tests

# 不需要任何 Key：起一个带毛病的模拟中转和一个模拟官方接口
PYTHONPATH=src python -m relayaudit.sim --port 8901 --official-port 8902 --preset messy
RELAYAUDIT_TARGET_KEY=sk-anything PYTHONPATH=src python -m relayaudit \
  --base-url http://127.0.0.1:8901 --official-key sk-anything --official-base-url http://127.0.0.1:8902
```

模拟器按官方文档的规则计 token、做缓存和签名，毛病由中转层动手脚产生（`honest`、`injected`、`swapped`、`diluted`、`forged`、`pooled`、`messy`）。它只用来验证判断逻辑，不代表真实接口的表现。

新增检测项要做三件事：在 `catalog.py` 登记，在 `probes/` 里实现，再写两个测试，一个证明正常中转不会误报，一个证明对应的毛病能抓到。

## English

An evidence-first audit of Claude API relays: authenticity, prompt injection, billing and protocol fidelity. Every finding links to the raw request and response behind it, and there is deliberately no total score. Standard library only. Report text is in Chinese; check ids, verdicts and the JSON schema are stable English identifiers. The rules come from Anthropic's documentation and have been exercised against a local simulator, not yet calibrated against the live API.

## License

AGPL-3.0，见 [LICENSE](LICENSE)。
