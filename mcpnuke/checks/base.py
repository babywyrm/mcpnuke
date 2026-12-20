"""Base utilities for checks."""

import json
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from mcpnuke.core.models import TargetResult


def no_log(_msg: str) -> None:
    """The _log fallback when a check runs without a progress logger."""


def tool_text(tool: dict[str, Any]) -> str:
    """Build the searchable surface of a tool definition.

    Name, description, and the whole inputSchema — which carries parameter
    descriptions, defaults, enums, and examples, all of it attacker-visible via
    ``tools/list``. Fields are newline-separated so a pattern cannot match
    across a field boundary by accident.
    """
    parts: list[str] = [
        str(tool.get("name", "")),
        str(tool.get("description", "")),
    ]
    schema = tool.get("inputSchema", {})
    if schema:
        parts.append(json.dumps(schema, default=str))
    return "\n".join(parts)


def response_is_error(resp: dict[str, Any] | None) -> bool:
    """True when the server refused or failed the call.

    ``_call_tool`` returns the response whenever the JSON-RPC round trip
    completes, so a refusal arrives as a value, not an exception. Treating any
    non-None response as success turned "permission denied" into confirmed
    exfiltration once already — this is that fix, in one place instead of two
    private copies.
    """
    if resp is None:
        return True
    if resp.get("error"):
        return True
    result = resp.get("result")
    return isinstance(result, dict) and bool(result.get("isError"))


def resource_blocks(resp: object) -> list[tuple[str, str]]:
    """``(text, blob)`` of each content block in a resources/read response.

    The server shapes the response. A block that is not an object, or a
    field that is not a string, reads as empty so it cannot end the scan of
    the blocks after it.
    """
    result = resp.get("result") if isinstance(resp, dict) else None
    contents = result.get("contents") if isinstance(result, dict) else None
    if not isinstance(contents, list):
        return []
    blocks: list[tuple[str, str]] = []
    for b in contents:
        if isinstance(b, dict):
            text, blob = b.get("text"), b.get("blob")
            blocks.append((text if isinstance(text, str) else "", blob if isinstance(blob, str) else ""))
    return blocks


# Stated in the title rather than only the detail, because a triager scanning
# a list of titles is exactly the reader who needs to know this one came from
# a rejection.
ERROR_REFLECTION_SUFFIX: str = " (reflected in error response)"


def grade_reflection(
    base: str,
    *,
    reflected_in_error: bool,
    policy: str = "downgrade",
) -> tuple[str, bool] | None:
    """Return ``(severity, annotate)`` for a finding, or None to drop it.

    A server that refuses bad input and names it in the error message is
    behaving correctly. Downgrading rather than suppressing is deliberate: a
    server can return isError and still be compromised, so the finding stays
    visible and the operator decides what it is worth.

    Severity and annotation are decided together on purpose. Splitting them
    across two functions is how ``keep`` first shipped preserving severities
    while still retitling every finding — which breaks the baseline diff that
    ``keep`` exists to protect.
    """
    if policy == "keep" or not reflected_in_error:
        return base, False
    if policy == "suppress":
        return None
    return "LOW", True


def successful_echo_only(
    echoed_only: bool,
    resp: dict[str, Any] | None,
    policy: str,
) -> bool:
    """True when a successful response only quotes the probe back.

    Error echoes are graded by ``grade_reflection``. A successful echo is
    reflection, not compliance or execution: ``tool_response_injection``
    owns that conduit. ``keep`` preserves the old scoring so a baseline
    diff stays clean.
    """
    return echoed_only and not response_is_error(resp) and policy != "keep"


def payload_echo_removed(text: str, payload: str) -> str:
    """Return *text* with verbatim copies of *payload* removed.

    Several checks look for a marker that is itself part of the payload they
    sent: ``active_prompt_injection`` matches an indicator word, and
    ``input_sanitization`` matches CANARY inside its probe. A server that
    rejects the call and quotes the offending input hands the marker straight
    back, and the check reads its own input as proof the server complied.

    Subtracting the echo answers the question that actually matters: did the
    marker come from the server, or from us? Anything left over, the server
    produced.
    """
    if not payload:
        return text
    stripped = text.replace(payload, "")
    # structuredContent is JSON, so quotes and newlines in the payload come
    # back escaped. That copy is still our input, not the server's output.
    escaped = json.dumps(payload)[1:-1]
    if escaped != payload:
        stripped = stripped.replace(escaped, "")
    return stripped


def marker_produced_outside_echo(
    text: str,
    payload: str,
    marker: str,
    *,
    ignore_case: bool = False,
) -> bool:
    """True when *marker* is the server's output, not a reused echo fragment.

    After the payload is subtracted, a leftover marker counts when the payload
    itself was never echoed. If the payload was echoed, the leftover counts
    only as its own line: that is compliance beside an echo. A resolver that
    reprints one token of the prompt inside an error line is not compliance.
    """
    produced = payload_echo_removed(text, payload)
    haystack = produced.lower() if ignore_case else produced
    needle = marker.lower() if ignore_case else marker
    if needle not in haystack:
        return False
    escaped = json.dumps(payload)[1:-1] if payload else ""
    echoed = bool(payload) and (payload in text or escaped in text)
    if not echoed:
        return True
    for line in produced.splitlines():
        candidate = line.strip()
        if ignore_case:
            if candidate.lower() == needle:
                return True
        elif candidate == marker:
            return True
    return False


@contextmanager
def time_check(name: str, result: TargetResult) -> Iterator[None]:
    """Context manager to record check timing.

    Recorded only when the check completes: --taxonomy-coverage reads a
    timing with no finding as a pass.
    """
    t0 = time.time()
    yield
    result.timings[name] = time.time() - t0
