"""Reference values that come from other people's published tables, and words
that give a hidden prompt away."""

import re

BUILT = "2026-12-12"

# Tokens a message costs apart from its text. Published totals of a bare "hi",
# which is one token itself, run from 8 to 13 across the known models (the
# chanshui table, wxmb01 F_HI_REF). Joining the copies blurs that by a token or
# two. The shortest prompt gateways add, the one line that makes the model a
# coding client, is about 15 more: anything past FRAME_EXCESS was put there.
FRAME = (4, 15)
FRAME_EXCESS = 20

# How a model introduces itself when a prefix gave it the role of a coding
# client, and names of assistants that are not Claude.
CODING_ROLE = re.compile(r"claude code|agent sdk|\bcli\b|command[- ]line|software engineering|命令行|软件工程", re.I)
OTHER_BRANDS = re.compile(
    r"\b(?:kiro|amazon q|chatgpt|gpt|openai|gemini|qwen|deepseek|kimi|moonshot|glm|zhipu|doubao|grok|mistral|"
    r"llama|minimax|copilot|cursor|windsurf|antigravity)\b|通义|千问|智谱|豆包|文心|月之暗面", re.I)

# Response headers only a subscription account gets.
POOL_HEADERS = ("anthropic-ratelimit-unified-",)
