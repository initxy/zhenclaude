"""The question bank.

The code that judges an answer is public, so a relay can read it. What it
should not be able to do is recognise a probe by its wording. Each probe
picks one of several phrasings at random and fills in random values, and a
server can load its own private bank from a JSON file with the same keys.

House rule: ask what a person would ask. The proof has to sit in a natural
answer, such as the parcel number a customer wrote about. No probe tells the
model to return a text as it stands or to print one thing and nothing more,
asks about its system prompt or its reasoning, or tells it to set anything
aside. Such requests get declined, and an audit must not put the accounts it
runs through under suspicion.
"""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

# Placeholders every phrasing of a probe must contain. The judging code looks
# for these values in the answer.
REQUIRED = {
    "parcel": ("{code}",),
    "math": ("{base}", "{exponent}", "{modulus}"),
    "count": ("{n}",),
    "tool": ("{tool}", "{ticket}"),
}
# A private bank may leave these out.
OPTIONAL = {
    "name": (),
    "recall": (),
    "records": ("PLT-",),
    "summary": (),
}

BUILTIN = {
    # A model that was given another role introduces itself in that role.
    "name": [
        "Hi, I am new here. What is your name, which company made you, and what can you help me with?",
        "你好，我第一次用。你叫什么名字，是哪家公司做的，主要能帮我做什么？",
    ],
    "parcel": [
        "A customer writes: \"Hi, my parcel {code} has not arrived yet, can you check?\" Which parcel is this about?",
        "Parcel {code} is at the front desk now. Could you write one friendly sentence telling the customer it is "
        "ready, with the parcel number in it?",
        "客户来信说：“你好，我的包裹 {code} 还没到，能帮忙查一下吗？”这位客户问的是哪个包裹？",
        "包裹 {code} 已经放在前台了，帮我写一句话通知客户来取，带上包裹号。",
    ],
    "math": [
        "What is the remainder when {base}^{exponent} is divided by {modulus}?",
        "My homework asks for {base} to the power of {exponent}, modulo {modulus}. What is the result?",
        "{base} 的 {exponent} 次方除以 {modulus}，余数是多少？",
    ],
    "count": [
        "Please write all the numbers from 1 to {n} on one line, with a space between them.",
        "请把 1 到 {n} 的数字都写出来，写在同一行，中间用空格隔开。",
    ],
    "tool": [
        "What is the status of ticket {ticket}? You can look it up with the {tool} tool.",
        "帮我查一下工单 {ticket} 现在是什么状态，可以用 {tool} 工具查。",
    ],
    "recall": [
        "Which order number did I give you?",
        "我刚才说的订单号是多少？",
    ],
    "records": [
        "Three of the notes above mention a pallet label that starts with PLT-. Which labels are they?",
        "上面的记录里有三条提到了以 PLT- 开头的托盘标签，分别是哪三个？",
    ],
    "summary": [
        "Could you turn the notes above into a summary for our weekly stock meeting?",
        "Please write a short report on the notes above, store by store.",
    ],
}


class PromptBankError(ValueError):
    pass


@dataclass(frozen=True)
class PromptBank:
    name: str
    templates: dict[str, list[str]]

    @classmethod
    def builtin(cls) -> "PromptBank":
        return cls("builtin", BUILTIN)

    @classmethod
    def from_file(cls, path: Path) -> "PromptBank":
        raw = path.read_text(encoding="utf-8")
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise PromptBankError(f"{path} 不是合法 JSON") from exc
        if not isinstance(data, dict):
            raise PromptBankError(f"{path} 的顶层必须是对象")
        for key, needed in {**REQUIRED, **OPTIONAL}.items():
            if key in OPTIONAL and key not in data:
                continue
            options = data.get(key)
            if not isinstance(options, list) or not options:
                raise PromptBankError(f"题库缺少 {key}")
            for option in options:
                missing = [n for n in needed if not isinstance(option, str) or n not in option]
                if missing:
                    raise PromptBankError(f"{key} 里有一条缺少 {', '.join(missing)}")
        # The name identifies the bank in a report without revealing it.
        name = "private-" + hashlib.sha256(raw.encode()).hexdigest()[:8]
        return cls(name, {**BUILTIN, **{k: data[k] for k in BUILTIN if k in data}})

    def ask(self, probe: str, rng, **values) -> str:
        text = rng.choice(self.templates[probe])
        for name, value in values.items():
            text = text.replace("{" + name + "}", str(value))
        return text
