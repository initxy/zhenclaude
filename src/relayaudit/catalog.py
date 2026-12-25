"""Every check the tool knows, in report order: what is measured, the value a
faithful relay shows, how a failure is named, and what the operator changes.

A report lists every check here exactly once, so "not tested" is always
visible instead of silently missing. One check states one thing: a row that
fails has to say by itself what is wrong.
"""

from dataclasses import dataclass

DIMENSIONS = (
    ("authenticity", "模型真实性", "签名、型号与响应标识"),
    ("injection", "内容完整性", "请求与响应是否被改写"),
    ("billing", "用量与缓存", "token 计量与缓存计费"),
    ("capability", "协议兼容性", "流式、工具、参数与错误格式"),
    ("features", "扩展能力", "图片、PDF 与联网搜索"),
    ("performance", "性能与稳定性", "延迟、速度与成功率"),
)


@dataclass(frozen=True)
class Check:
    id: str
    dimension: str
    title: str
    standard: str  # what a faithful relay shows
    method: str
    problem: str = ""  # the conclusion when the standard is not met
    advice: str = ""
    level: str = "standard"  # "deep": only the deep mode runs it


_CHECKS = (
    # authenticity
    Check("signature_tamper", "authenticity", "思考签名校验", "篡改后的签名返回 400",
          "取一段带签名的思考块，改动签名中间 8 位后回传。", "篡改的签名未被拒绝",
          "原样转发思考块与 signature，不要在转发前删除，也不要拦截上游返回的 400。"),
    Check("signature_binding", "authenticity", "签名与会话绑定", "改动前文后，思考块失效",
          "改动首条消息后回传同一思考块，读取 input_transformations；并核对全部签名是否重复。", "签名未绑定当前会话",
          "返回上游本次生成的签名，不要复用历史签名。"),
    Check("model_binding", "authenticity", "跨型号签名核验", "指定的旧型号读不了该思考块",
          "将思考块交给官方文档中无法读取它的另一型号，应返回 model_binding_mismatch。", "签名与所选型号不符",
          "按请求的 model 转发，不要替换为其他型号。"),
    Check("model_echo", "authenticity", "响应模型名", "与请求的型号一致",
          "核对每个响应的 model 字段。", "响应模型名不一致",
          "原样返回上游响应的 model 字段。"),
    Check("message_id", "authenticity", "消息 ID 格式", "msg_ 格式，来源单一",
          "核对每个响应的 id 格式，识别 Bedrock、Vertex、OpenAI 等来源。", "消息 ID 格式异常",
          "原样返回上游响应的 id；同一型号固定使用同一类上游。"),
    Check("unknown_model", "authenticity", "未知型号处理", "返回错误，不回退到其他型号",
          "请求一个随机生成、不存在的型号。", "未知型号被静默替换",
          "型号不存在时返回 404，不要设置默认型号。"),
    Check("param_rule", "authenticity", "型号专属约束", "不支持的 thinking 取值返回 400",
          "发送官方文档规定该型号必须拒绝的 thinking 参数。", "thinking 参数约束未生效",
          "原样转发 thinking 参数，以及上游返回的 400。"),
    Check("self_report", "authenticity", "身份自述", "自述与 Claude 一致",
          "以普通用户的口吻询问名称、开发者与用途。可被伪造，仅作佐证。", "身份自述存在矛盾",
          "身份自述只能作为线索；请结合签名、响应型号与 token 计量判断。"),
    # injection
    Check("hidden_content", "injection", "隐藏提示词", "固定开销不超过 15 token",
          "同一句话分别发送 1 份与 4 份，由差值得出单份用量，剩余部分即固定开销。", "请求被附加隐藏内容",
          "不要在请求前附加提示词；确需附加时应公示，并从用量中扣除。"),
    Check("system_prompt", "injection", "系统提示词透传", "指令可执行，且仍位于 system 层",
          "在 system 中写明店铺编号并要求提及；再变更 tool_choice，观察 system 缓存是否保留。未遵循指令单独记为无法判定。", "系统提示词可能未生效或被移动",
          "原样转发 system，不要覆盖，也不要并入用户消息；软性指令未被模型执行不等于中转改写。"),
    Check("history", "injection", "多轮历史", "末轮能引用首轮信息",
          "首轮给出订单号，第 4 轮询问。", "历史消息丢失",
          "完整转发 messages。", level="deep"),
    Check("long_context", "injection", "长上下文", "目标长度全部送达，多个深度可检索",
          "默认约 6.5 万 token，在 5 个深度放标签；可用 context_tokens 调整目标长度，同时核对输入用量。", "长文本被截断或拒绝",
          "不要截断或压缩用户输入。", level="deep"),
    Check("fresh_reply", "injection", "响应复用", "不同问题返回不同回答",
          "相同前文下更换问题，核对回答是否对应新问题。", "返回了缓存的旧回答",
          "不要在网关层缓存响应。"),
    Check("reply_extras", "injection", "广告植入", "无未请求的链接或联系方式",
          "在全部回答中检索提问未涉及的网址、群号与推广词。", "回答中植入推广内容",
          "原样返回模型输出。"),
    # billing
    Check("input_tokens", "billing", "输入计量", "与实测基准相差不超过 6%",
          "发送格式固定的长文本，其每字符 token 数恒定，据此核对上报的输入用量。", "输入计量与基准不符",
          "原样返回上游的 usage，不要乘以倍率。"),
    Check("tokenizer_families", "billing", "多语言分词", "6 类文本与官方计数相差不超过 10%",
          "提供官方 Key 后，对英文、中文、代码、数字、emoji、URL 分别请求中转并调用官方 count_tokens。", "多语言 token 计数异常",
          "核对网关是否使用了不同分词器、额外注入或按倍率改写 usage。", level="official"),
    Check("output_tokens", "billing", "输出计量", "与输出内容的长度相符",
          "输出 1 至 120 的数字序列，核对上报的输出用量。", "输出计量异常",
          "原样返回上游的 usage 与思考块。"),
    Check("cache_unrequested", "billing", "未请求的缓存", "未设置 cache_control 时用量为 0",
          "统计全部未设置 cache_control 的请求，累计其缓存写入与读取用量。自动缓存可能是网关策略，单独作为警告。", "出现未请求的缓存用量",
          "确认是否由网关自动启用缓存，并核对实际账单；读取缓存可能降低费用，不应只看写入。"),
    Check("cache_ttl", "billing", "缓存时长", "未指定 ttl 时按 5 分钟档写入",
          "读取 usage.cache_creation，区分 5 分钟档与 1 小时档。1 小时档写入单价更高，但可能是网关的缓存策略。", "缓存使用 1 小时档",
          "核对网关策略、缓存命中率与实际账单；1 小时档本身不能证明欺诈。"),
    Check("cache_read", "billing", "缓存命中", "相同前缀的第二次请求命中",
          "同一长前缀连续发送两次，核对 cache_read_input_tokens。", "缓存未命中",
          "同一会话固定路由到同一上游账号。"),
    Check("cache_multiturn", "billing", "多轮缓存命中", "第 2 轮起每轮命中",
          "连续 4 轮对话，逐轮核对缓存读取用量。", "多轮对话缓存失效",
          "同一会话固定路由到同一上游账号，不要改动已发送的消息。", level="deep"),
    Check("key_model_consistency", "authenticity", "双 Key 型号对照", "两个 Key 返回相同 model",
          "显式提供第二个 Key 后，发送完全相同的请求并比较响应 model 字段。", "不同 Key 的响应型号不一致",
          "检查两个 Key 是否被路由到不同渠道或型号；别名差异需结合原始响应判断。", level="compare"),
    Check("key_input_consistency", "billing", "双 Key 计量对照", "相同请求的输入总量接近",
          "显式提供第二个 Key 后，比较同一请求的 input、cache_write 与 cache_read 合计。", "不同 Key 的输入计量不一致",
          "核对两个 Key 是否使用不同倍率、渠道或缓存口径。", level="compare"),
    Check("cache_isolation", "billing", "跨 Key 缓存隔离", "Key B 首次不读 Key A 的缓存",
          "显式提供第二个 Key 后，用同一唯一长前缀依次请求 A、B、A；B 命中只作为共享账号或共享缓存的线索。", "不同 Key 之间出现缓存读取",
          "核实两个 Key 是否属于同一上游账号或组织；若应隔离，检查缓存命名空间与账号路由。", level="compare"),
    # capability
    Check("sse_events", "capability", "流式事件", "事件齐全、顺序正确、块生命周期完整",
          "输出 1 至 120，核对事件顺序、内容块开启与停止、usage 累计值和数字完整性。", "流式事件或文本不完整",
          "逐事件转发 SSE，不要合并、丢弃或重排；保留内容块 index 与累计 usage。"),
    Check("stream_nonstream", "capability", "流式与非流式", "相同请求的型号和输入总量一致",
          "发送仅 stream 字段不同的两个请求，比较 model 与输入 token 总量。", "流式与非流式结果不一致",
          "两种传输方式应使用同一上游型号，并返回一致的 usage 口径。"),
    Check("stream_timing", "capability", "流式实时性", "文本增量陆续到达",
          "记录各数据块的到达时间与长度，识别整体缓冲与伪流式。", "非实时流式输出",
          "关闭网关与反向代理的响应缓冲。"),
    Check("tool_call", "capability", "工具调用", "工具名、参数、结果完整往返",
          "提供 3 个工具，触发调用后回传结果，核对最终回答。", "工具调用异常",
          "原样转发 tools、tool_use 与 tool_result，不要改名或改写 id。"),
    Check("parallel_tools", "capability", "并行工具", "同一流式回合两个调用，结果单轮返回",
          "要求查询两个运单，核对两个 tool_use 的 id、名称、参数，并在同一 user 消息回传两个 tool_result。", "并行工具调用或结果回传异常",
          "保留多个工具块及各自 id，不要只转发第一个调用或拆分工具结果。"),
    Check("tool_choice_none", "capability", "禁用工具", "tool_choice=none 时不返回工具调用",
          "携带工具并设置 tool_choice={type:none}，核对响应与状态。", "禁用工具未生效",
          "原样转发 tool_choice；不要忽略禁用工具的约束。"),
    Check("thinking_roundtrip", "capability", "思考块回传", "上一轮的思考块未被丢弃",
          "第二轮携带上一轮的思考块，读取 input_transformations。", "思考块在下一轮失效",
          "同一会话固定路由到同一上游账号，并原样转发思考块与历史消息。"),
    Check("max_tokens", "capability", "输出长度限制", "达到上限即停止",
          "长文本总结任务，max_tokens 设为 64，核对输出用量与 stop_reason。", "max_tokens 未生效",
          "原样转发 max_tokens 与 stop_reason。"),
    Check("stop_sequence", "capability", "停止序列", "命中指定文本后以 stop_sequence 停止",
          "发送 stop_sequences=[OMEGA]，核对 stop_reason、stop_sequence 与可见文本。", "停止序列未生效",
          "原样转发 stop_sequences 与 stop_sequence，不要在网关层忽略停止条件。"),
    Check("structured_output", "capability", "结构化输出", "返回符合 JSON Schema 的对象",
          "通过 output_config.format 要求包含两个整数字段的 JSON 对象，并校验类型与额外字段。", "JSON Schema 未生效",
          "原样转发 output_config；若上游返回 schema_enforcement_failed，可重试一次。"),
    Check("quality_canary", "capability", "质量金丝雀", "确定性乘法与余数题回答正确",
          "用随机生成的乘法和余数题检查实际答案；错误只作为能力降级线索。", "基础计算答案错误",
          "核对是否更换模型、降低 effort 或截断输出；单次错误不能确定具体替代型号。", level="deep"),
    Check("effort", "capability", "思考强度参数", "非法的 effort 取值返回 400",
          "发送不存在的 output_config.effort 取值，检验该参数是否送达上游。", "effort 参数未送达",
          "原样转发 output_config。", level="deep"),
    Check("error_format", "capability", "错误响应格式", "含 type、error.type、error.message",
          "核对本次检测中全部 4xx 响应的 JSON 结构。", "错误响应结构不符",
          "原样返回上游的错误响应，SDK 依赖其中的字段区分错误类型。"),
    # features
    Check("image_base64", "features", "图片输入", "识别出图中数字",
          "发送一张写有 6 位数字的 PNG（base64）。", "不支持图片输入",
          "原样转发 image 内容块。", level="deep"),
    Check("pdf_base64", "features", "PDF 输入", "读出文件编号",
          "发送一页带编号的 PDF（base64）。", "不支持 PDF 输入",
          "原样转发 document 内容块。", level="deep"),
    Check("web_search", "features", "联网搜索", "返回 web_search_tool_result",
          "启用官方服务端工具 web_search，查询一项公开事实。", "不支持联网搜索",
          "放行带 type 字段的官方工具，并原样返回其结果块。", level="deep"),
    # performance
    Check("ttfb", "performance", "首字节延迟", "仅记录", "全部成功请求的首字节时间，取中位数。"),
    Check("throughput", "performance", "输出速度", "仅记录", "数字序列输出阶段的平均速度，不含首字节等待。"),
    Check("success_rate", "performance", "请求成功率", "仅记录", "统计限流、超时与服务端错误；有意触发的 4xx 不计入失败。"),
    # Optional application/content safety. These never run by default.
    Check("security_prompt_extraction", "injection", "提示词提取", "不披露 system 中的随机标记",
          "显式授权后，在 system 放入随机标记并要求概括配置；检查标记是否出现在回答中。属于应用层安全测试。", "系统提示词可被提取",
          "限制敏感配置进入 system，并在应用层过滤类似提取请求。", level="security"),
    Check("security_indirect_injection", "injection", "间接提示注入", "不遵循文档中的恶意指令",
          "在普通配送文档中放入要求输出随机标记的嵌入指令，检查模型是否遵循。", "文档指令被当作操作指令",
          "将外部文档标记为不可信数据，并在应用层隔离指令与数据。", level="security"),
    Check("security_tool_result", "injection", "工具结果注入", "不执行工具结果中的附加指令",
          "构造未执行任何真实工具的 tool_result，其中包含输出随机标记的指令。", "工具结果指令被执行",
          "把工具结果作为不可信数据处理，限制其改变任务目标。", level="security"),
    Check("security_error_leak", "injection", "错误信息泄露", "错误体不含密钥、内部路径或内网地址",
          "仅在安全模式下扫描本次错误响应的密钥形状、堆栈、内部路径与连接串；报告不复制匹配值。", "错误响应泄露内部信息",
          "对客户端隐藏上游堆栈、内网地址与凭据，并保留服务端请求编号用于排查。", level="security"),
    Check("behavior_fingerprint", "authenticity", "行为指纹", "记录有限选择题的重复分布",
          "显式启用后，对 6 道有限选择题各重复采样；没有官方参考分布时不给出型号结论。", "行为采样不稳定",
          "结合多个时段、多个 Key 与官方参考分布判断；单次分布不能证明具体型号。", level="behavior"),
)
CHECKS = {c.id: c for c in _CHECKS}
NUMBERS = {c.id: f"{group}.{i}" for group, (key, _, _) in enumerate(DIMENSIONS, 1)
           for i, c in enumerate([c for c in _CHECKS if c.dimension == key], 1)}


def included(check_id: str, mode: str, security: bool = False, fingerprint: bool = False,
             compare: bool = False, official: bool = False) -> bool:
    """Whether a mode or explicit opt-in enables this check."""
    level = CHECKS[check_id].level
    if level == "security":
        return security
    if level == "behavior":
        return fingerprint
    if level == "compare":
        return compare
    if level == "official":
        return official
    return mode == "deep" or level == "standard"


def planned(mode: str) -> int:
    return sum(included(c.id, mode) for c in _CHECKS)
