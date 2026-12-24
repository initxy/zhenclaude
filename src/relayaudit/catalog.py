"""Every check the tool knows: what it is called, what it looks at, how to put
a failure in a few plain words, and what the relay should do about it.

A report lists every check here exactly once, so "not measured" is always
visible instead of silently missing. The people who read it mostly do not know
the API: titles, problems and `what` stay free of protocol terms. `advice` is
for the relay's operator and may name fields.
"""

from dataclasses import dataclass

DIMENSIONS = (
    ("authenticity", "模型真假", "是不是你选的那个 Claude"),
    ("injection", "偷加内容", "有没有往对话里塞东西"),
    ("billing", "用量计费", "token 有没有多算"),
    ("capability", "日常使用", "聊天、工具、长文章正不正常"),
    ("features", "官方功能", "图片、PDF、联网能不能用"),
    ("performance", "速度稳定", "快不快，会不会出错"),
)


@dataclass(frozen=True)
class Check:
    id: str
    dimension: str
    title: str
    problem: str  # what a failure means, in a few words
    what: str
    advice: str = ""
    level: str = "standard"  # "deep": only the deep mode runs it
    official: bool = False


_CHECKS = (
    # authenticity
    Check("signature_genuine", "authenticity", "官方认不认", "官方不认它的签名",
          "回答里带着官方的签名，别人造不出来。拿去请官方核对。",
          "官方返回的思考内容和签名要原样转给用户，不要自己生成或改写。", official=True),
    Check("model_witness", "authenticity", "是不是你选的型号", "不是你选的型号",
          "请官方分辨，这个签名到底出自哪个型号。",
          "用户选哪个型号就转给哪个型号，不要换。", official=True),
    Check("signature_samples", "authenticity", "多问几次会不会换模型", "有时会换成别的模型",
          "连问 5 道题，每次都请官方核对，抓偶尔偷换的。",
          "所有请求都用用户选的型号，不要掺别的。", level="deep", official=True),
    Check("signature_fresh", "authenticity", "签名是不是现做的", "签名不是现做的",
          "把签名改坏，或者挪到别的对话里用，真的就会失效。",
          "每次都返回官方这一次生成的签名，不要拿旧的顶替，也不要在转发时删掉思考内容。"),
    Check("model_echo", "authenticity", "返回的模型名", "返回的模型信息对不上",
          "每个回答都写着模型名和编号，应该前后一致。",
          "不要改返回里的模型名和编号，同一个模型固定用同一种来源。"),
    Check("unknown_model", "authenticity", "编一个假模型名", "会悄悄换成别的模型",
          "应该报错。照样回答，说明它会悄悄换模型。",
          "遇到不认识的模型名就报错，不要换成默认模型。"),
    Check("param_rule", "authenticity", "型号的特有反应", "反应不像这个型号",
          "有一种设置这个型号不支持，发过去应该报错。",
          "思考设置（thinking）和官方的报错都要原样转发。"),
    Check("self_report", "authenticity", "问它是谁", "自称是别的模型",
          "直接问它叫什么、谁做的。这句话可以造假，只作参考。",
          "用户选哪个型号就转给哪个型号，也不要另加改变身份的提示词。"),
    # injection
    Check("hidden_content", "injection", "有没有偷加内容", "偷偷加了内容",
          "同一句话发一遍，再重复几遍发一次，固定多出来的就是偷加的。",
          "不要在用户的提问前面加提示词。一定要加，就告诉用户，并从用量里扣掉。"),
    Check("context_binding", "injection", "对话有没有被改", "改过你的对话",
          "签名里记着原来的对话，官方一核对就知道改没改。",
          "系统提示词、工具和对话内容都要原样转发，不要增删。", official=True),
    Check("reply_extras", "injection", "有没有夹广告", "回答里夹了广告",
          "翻一遍所有回答，找没问过的网址和群号。",
          "模型怎么回答就怎么返回，不要另加推广。"),
    # billing
    Check("token_shapes", "billing", "输入 token 数", "输入 token 数对不上",
          "同一段话，和官方算出来的比一比。",
          "官方返回多少就报多少，不要乘倍数。", official=True),
    Check("output_tokens", "billing", "输出 token 数", "输出 token 数不对",
          "回答有多长，token 就该有多少。",
          "官方返回多少就报多少。"),
    Check("cache_unmarked", "billing", "有没有乱算缓存", "乱算缓存",
          "没要求缓存就不该算缓存，也不该换成更贵的那种。",
          "不要替用户打开缓存，也不要把 5 分钟的缓存改成 1 小时。"),
    Check("cache_read", "billing", "缓存省不省钱", "缓存没有省到钱",
          "同一段长文字发两次，第二次应该便宜很多。",
          "同一个对话固定用同一个上游账号，不要轮着换。"),
    Check("cache_multiturn", "billing", "连续聊天省不省钱", "连续聊天时缓存常失效",
          "连聊 4 轮，后面几轮都应该用得上缓存。",
          "同一个对话固定用同一个上游账号，也不要改动已经发过的内容。", level="deep"),
    # capability
    Check("stream_delivery", "capability", "边写边显示", "边写边显示不正常",
          "看文字是不是一点点出来，有没有丢字。",
          "流式内容要原样转发，关掉网关和反向代理的响应缓冲。"),
    Check("tool_call", "capability", "能不能用工具", "用工具时会出错",
          "Claude Code 这类编程工具，每一步都靠它。",
          "工具、工具调用和工具结果都要原样转发，不要改名字和编号。"),
    Check("thinking_roundtrip", "capability", "接着聊会不会断", "接着聊会丢掉前面的思考",
          "带上上一轮的思考继续聊，应该还接得上。",
          "同一个对话固定用同一个上游账号，思考内容要原样转发。"),
    Check("fresh_reply", "capability", "会不会发旧回答", "拿旧回答应付",
          "问题换了，回答也该换。",
          "不要把以前的回答存起来重复发。"),
    Check("system_prompt", "capability", "系统提示词", "系统提示词没有原样送到",
          "提前给它定个要求，看它照不照做，有没有被挪到别处。",
          "原样转发 system，不要覆盖，也不要塞进用户消息里。"),
    Check("max_tokens", "capability", "长度限制", "长度限制不管用",
          "要求写短一点，到了长度就该停。",
          "原样转发 max_tokens 和 stop_reason。"),
    Check("effort_levels", "capability", "思考有没有被调低", "思考被调低了",
          "同一道题，让它多想和少想，用量应该差很多。",
          "原样转发 output_config.effort。", level="deep"),
    Check("history", "capability", "记不记得前面的话", "记不住前面的话",
          "第一轮告诉它一个订单号，最后一轮再问。",
          "把整个对话原样转发。", level="deep"),
    Check("long_context", "capability", "长文章会不会被截断", "长文章被截断",
          "发一篇约 5 万 token 的长文，看头、中、尾读没读到。",
          "不要截短或压缩用户的内容。", level="deep"),
    # features
    Check("image_base64", "features", "看图", "看不了图",
          "发一张写着数字的图，看它认不认得出。",
          "原样转发图片。", level="deep"),
    Check("pdf_base64", "features", "读 PDF", "读不了 PDF",
          "发一份带编号的 PDF，看它读不读得出。",
          "原样转发文件。", level="deep"),
    Check("web_search", "features", "联网搜索", "不能联网搜索",
          "让它上网查一件事。",
          "官方工具（带 type 的）和它返回的结果都要原样转发。", level="deep"),
    # performance
    Check("latency", "performance", "快不快", "", "等多久开始回答，每秒写多少。"),
    Check("transient_errors", "performance", "出错次数", "", "检测时碰到几次限流、超时或服务器出错。"),
)
CHECKS = {c.id: c for c in _CHECKS}


def included(check_id: str, mode: str) -> bool:
    """Whether a mode runs this check."""
    return mode == "deep" or CHECKS[check_id].level == "standard"


def planned(mode: str, official: bool) -> int:
    """How many checks a run can decide, with or without an official key."""
    return sum(included(c.id, mode) and (official or not c.official) for c in _CHECKS)
