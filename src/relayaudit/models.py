"""Per-model rules the probes rely on.

Everything here comes from Anthropic's public documentation, recorded on
RULES_RECORDED. None of it has been calibrated against the live API yet, so
reports carry `rules.calibrated = false` until CALIBRATED_ON is set.

- cache_min:     smallest cacheable prefix in tokens
- thinking:      request value that lets the model think
- effort:        whether output_config.effort is accepted
- rejected:      a `thinking` value the model answers with a 400
- account_bound: thinking blocks only work in the account that made them
- witness:       a model documented as NOT reading this model's thinking
                 blocks while reading those of cheaper or older models. A
                 block it can read was therefore not made by this model.
"""

from dataclasses import dataclass

RULES_RECORDED = "2026-12-23"
CALIBRATED_ON: str | None = None

ADAPTIVE = {"type": "adaptive"}
# The 4.6 models return a summary of the reasoning unless told not to. An audit
# needs the signature only.
QUIET = {"type": "adaptive", "display": "omitted"}
DISABLED = {"type": "disabled"}
BUDGETED = {"type": "enabled", "budget_tokens": 2048}


@dataclass(frozen=True)
class ModelProfile:
    id: str
    name: str
    cache_min: int | None = None
    thinking: dict | None = None
    effort: bool = True
    rejected: dict | None = None
    account_bound: bool = False
    witness: str | None = None
    listed: bool = True


_PROFILES = (
    ModelProfile("claude-opus-5-6", "Claude Opus 5.6", 512, ADAPTIVE,
                 rejected=DISABLED, account_bound=True, witness="claude-opus-5-5"),
    ModelProfile("claude-opus-5-5", "Claude Opus 5.5", 512, ADAPTIVE,
                 rejected=DISABLED, witness="claude-sonnet-5-5"),
    ModelProfile("claude-opus-5", "Claude Opus 5", 512, ADAPTIVE,
                 rejected=BUDGETED, witness="claude-sonnet-5-5"),
    ModelProfile("claude-opus-4-8", "Claude Opus 4.8", 1024, ADAPTIVE, rejected=BUDGETED),
    ModelProfile("claude-opus-4-7", "Claude Opus 4.7", 2048, ADAPTIVE, rejected=BUDGETED),
    ModelProfile("claude-opus-4-6", "Claude Opus 4.6", 4096, QUIET),
    ModelProfile("claude-sonnet-5-6", "Claude Sonnet 5.6", 512, ADAPTIVE,
                 rejected=DISABLED, account_bound=True, witness="claude-opus-5-5"),
    ModelProfile("claude-sonnet-5-5", "Claude Sonnet 5.5", 512, ADAPTIVE,
                 rejected=DISABLED, account_bound=True, witness="claude-sonnet-5"),
    ModelProfile("claude-sonnet-5", "Claude Sonnet 5", 1024, ADAPTIVE, rejected=BUDGETED),
    ModelProfile("claude-sonnet-4-6", "Claude Sonnet 4.6", 1024, QUIET),
    ModelProfile("claude-haiku-5-5", "Claude Haiku 5.5", 512, ADAPTIVE,
                 rejected=BUDGETED, account_bound=True),
    ModelProfile("claude-haiku-4-5", "Claude Haiku 4.5", 4096, BUDGETED, effort=False),
    ModelProfile("claude-fable-5-2", "Claude Fable 5.2", 512, ADAPTIVE,
                 rejected=DISABLED, account_bound=True, witness="claude-opus-5-5"),
    ModelProfile("claude-fable-5-1", "Claude Fable 5.1", 512, ADAPTIVE,
                 rejected=DISABLED, witness="claude-opus-5-5"),
    ModelProfile("claude-fable-5", "Claude Fable 5", 512, ADAPTIVE,
                 rejected=DISABLED, witness="claude-opus-5-5"),
)
# Signatures remember the conversation they were made in. For the second set a
# changed conversation is a 400 on every account; for the rest it depends.
RECORDS_HISTORY = {"claude-opus-5-6", "claude-opus-5-5", "claude-sonnet-5-6", "claude-sonnet-5-5", "claude-haiku-5-5",
                   "claude-fable-5-2", "claude-fable-5-1"}
ENFORCES_HISTORY = {"claude-opus-5-6", "claude-sonnet-5-6", "claude-fable-5-2"}
PROFILES = {p.id: p for p in _PROFILES}
DEFAULT_MODEL = "claude-opus-5-6"


def profile_for(model: str) -> ModelProfile:
    """The profile for a model id, or a bare one with every rule unknown."""
    known = PROFILES.get(model)
    if known:
        return known
    return ModelProfile(model, model, None, ADAPTIVE, effort=False, listed=False)
