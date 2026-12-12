"""Channel fingerprints from response headers and id shapes.

Weak evidence only: a header names a stack, it does not prove tampering.
Findings here are reported as signals, never as hard anomalies.
"""

import re

from ..baselines import GATEWAY_HEADERS, POOL_HEADERS
from ..verdict import Finding, ProbeResult, Verdict

FAMILY = "channel"
MSG_ID = re.compile(r"^msg_[0-9A-Za-z]{20,}$")


def identify(reply_headers: dict, message_id: str | None) -> ProbeResult:
    lowered = {k.lower(): v for k, v in (reply_headers or {}).items()}
    signals = []
    for header in POOL_HEADERS:
        if any(name.startswith(header) for name in lowered):
            signals.append({"kind": "pool_header", "header": header})
    for header in GATEWAY_HEADERS:
        if any(name.startswith(header) for name in lowered):
            signals.append({"kind": "gateway_header", "header": header})
    if message_id and not MSG_ID.match(message_id):
        signals.append({"kind": "message_id_shape", "id_prefix": message_id[:12]})

    findings = []
    if signals:
        findings.append(Finding(FAMILY, "fingerprint", Verdict.UNKNOWN,
                                "upstream stack named itself; informational, not a failure",
                                {"signals": signals}))
    else:
        findings.append(Finding(FAMILY, "fingerprint", Verdict.PASS,
                                "no pool or gateway fingerprint in the response frame"))
    return ProbeResult(FAMILY, True, findings, {"signals": signals})
