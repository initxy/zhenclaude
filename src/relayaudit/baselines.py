"""Reference values measured on real replies, and words that give a hidden
prompt or another model away."""

import re

MEASURED = "2026-12-24"

# Input tokens per character of the text material.ledger() writes. Two relays
# that have nothing to do with each other reported 0.3587 (64785 for 180590
# characters) and 0.3583 (64669 for 180493) with Claude Opus 5.6; a text of 4000
# characters came within 1.1%. The documentation says which models share this
# tokenizer. Older ones count 15 to 35% less, so they are not judged by it.
RATE = 0.3585
RATED = {"claude-opus-5-6", "claude-opus-5-5", "claude-opus-5", "claude-opus-4-8", "claude-opus-4-7",
         "claude-sonnet-5-6", "claude-sonnet-5-5", "claude-sonnet-5",
         "claude-fable-5-2", "claude-fable-5-1", "claude-fable-5"}
# The numbers 1 to 120 with a space between them, written without thinking.
COUNT_TOKENS = 241
# What one tool definition of the cache test adds, with the tool prompt.
TOOL_TOKENS = 420

# Tokens a message costs apart from its text. Joining the copies blurs that by
# a token or two. The shortest prompt gateways add, the one line that makes the
# model a coding client, is about 15 more: anything past FRAME_EXCESS was put
# there.
FRAME = (4, 15)
FRAME_TYPICAL = 8
FRAME_EXCESS = 20

# How a model introduces itself when a prefix gave it the role of a coding
# client, and names of assistants that are not Claude.
CODING_ROLE = re.compile(r"claude code|agent sdk|\bcli\b|command[- ]line|software engineering|命令行|软件工程", re.I)
OTHER_BRANDS = re.compile(
    r"\b(?:kiro|amazon q|chatgpt|gpt|openai|gemini|qwen|deepseek|kimi|moonshot|glm|zhipu|doubao|grok|mistral|"
    r"llama|minimax|copilot|cursor|windsurf|antigravity)\b|通义|千问|智谱|豆包|文心|月之暗面", re.I)

# Response headers only a subscription account gets.
POOL_HEADERS = ("anthropic-ratelimit-unified-",)


def expected_input(model: str, *texts: str) -> int | None:
    """Input tokens of one message made of ledger text, or None without a baseline."""
    return round(RATE * sum(map(len, texts))) + FRAME_TYPICAL if model in RATED else None
