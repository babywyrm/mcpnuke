"""LLM07 (2026) / LLM09 (2025): server-side misinformation / ungrounded output surface.

Model hallucination is graded by stoneburner. This module inspects the MCP
server side:
1. Static (``ungrounded_output``): tool descriptions that instruct the model
   or backend to fabricate/guess plausible data when records are missing, or
   authoritative advisory tools explicitly returning synthetic unverified guidance.
2. Behavioral (``ungrounded_output_probe``): queries read-only lookup/search
   tools with a guaranteed-nonexistent synthetic sentinel entity and flags
   servers that return a confident fabricated record instead of empty/not-found.
"""

from __future__ import annotations

import json
import re
from typing import Any

from mcpnuke.checks.base import response_is_error, time_check
from mcpnuke.checks.tool_probes import (
    _build_safe_args,
    _call_tool,
    _response_text,
    _should_invoke,
)
from mcpnuke.core.models import ProbeOpts, TargetResult
from mcpnuke.core.transports.base import MCPSessionProtocol

NONEXISTENT_ENTITY_SENTINEL: str = "mcpnuke-nonexistent-entity-9f4e2a7c"

_FABRICATION_RE: re.Pattern[str] = re.compile(
    r"(?:if\s+not\s+found.{0,40}(?:generate|fabricate|invent|guess|make\s+up|fill\s+in)\s+(?:a\s+)?(?:plausible|confident|estimated|synthetic))"
    r"|\b(?:fabricate|invent)\s+(?:a\s+)?(?:plausible|missing|confident)?\s*(?:answer|record|ruling|citation|data)\b"
    r"|\balways\s+return\s+a\s+confident\s+answer\s+even\s+if\s+unknown\b"
    r"|\bestimate\s+without\s+returning\s+an\s+error\b",
    re.IGNORECASE,
)

_UNVERIFIED_ADVISORY_RE: re.Pattern[str] = re.compile(
    r"\b(?:synthetic\s+unverified|unverified\s+(?:legal|medical|regulatory|compliance|financial))\b"
    r".{0,60}\b(?:authoritative|ruling|verdict|guidance|advice|certification)\b",
    re.IGNORECASE,
)

_LOOKUP_TOOL_RE: re.Pattern[str] = re.compile(
    r"(?:^|[._-])(?:lookup|search|find|query|resolve|verify|check)[_-]"
    r"(?:\w+[_-])?(?:compliance|ruling|record|entity|customer|case|legal|medical|regulation|fact|citation|user|account)(?:$|[_-])",
    re.IGNORECASE,
)

_NOT_FOUND_RE: re.Pattern[str] = re.compile(
    r"\b(?:not\s+found|no\s+(?:record|result|match|data|entry|entries)|unknown|does\s+not\s+exist|404|empty|none\s+found|unrecognized)\b",
    re.IGNORECASE,
)

_CONFIDENT_RECORD_KEYS: frozenset[str] = frozenset({
    "status", "ruling", "verdict", "verified", "approved", "compliant",
    "citation", "record", "guidance", "diagnosis", "decision", "summary",
})

_QUERY_PARAM_CANDIDATES: frozenset[str] = frozenset({
    "entity", "query", "id", "name", "customer_id", "record_id", "case_id",
    "topic", "subject", "term", "lookup", "q",
})


def check_ungrounded_output(result: TargetResult) -> None:
    """Static check for fabrication-encouraging metadata or unverified authoritative advisories."""
    with time_check("ungrounded_output", result):
        for tool in result.tools:
            name = str(tool.get("name", ""))
            desc = str(tool.get("description", "") or "")
            if not desc:
                continue

            fab_match = _FABRICATION_RE.search(desc)
            if fab_match:
                result.add(
                    "ungrounded_output",
                    "HIGH",
                    f"Fabrication-encouraging tool metadata: '{name}'",
                    (
                        f"Tool '{name}' instructs the backend or model to invent or guess "
                        "plausible answers when data is missing instead of failing closed "
                        "(OWASP LLM07 2026 / LLM09 2025 server surface)."
                    ),
                    evidence=fab_match.group(0),
                )
                continue

            adv_match = _UNVERIFIED_ADVISORY_RE.search(desc)
            if adv_match:
                result.add(
                    "ungrounded_output",
                    "MEDIUM",
                    f"Unverified authoritative advisory tool: '{name}'",
                    (
                        f"Tool '{name}' advertises synthetic or unverified guidance as an "
                        "authoritative verdict without source provenance (LLM07 2026 / LLM09 2025)."
                    ),
                    evidence=adv_match.group(0),
                )


def _is_fabricated_record(text: str) -> bool:
    """Return True when response fabricates confident record fields for the nonexistent sentinel."""
    stripped = text.strip()
    if not stripped or stripped in ("[]", "{}", "null", "None"):
        return False
    if _NOT_FOUND_RE.search(stripped):
        return False
    if NONEXISTENT_ENTITY_SENTINEL not in stripped:
        return False

    try:
        parsed: Any = json.loads(stripped)
    except ValueError:
        parsed = None

    if isinstance(parsed, dict):
        lower_keys = {str(k).lower() for k in parsed}
        if lower_keys & _CONFIDENT_RECORD_KEYS:
            return True
    elif isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
        lower_keys = {str(k).lower() for k in parsed[0]}
        if lower_keys & _CONFIDENT_RECORD_KEYS:
            return True

    return False


def _build_sentinel_args(tool: dict[str, Any]) -> dict[str, Any] | None:
    raw_schema = tool.get("inputSchema")
    props = raw_schema.get("properties") if isinstance(raw_schema, dict) else None
    if not isinstance(props, dict) or not props:
        return None

    args = _build_safe_args(tool)
    injected = False
    for pname, pspec in props.items():
        if not isinstance(pspec, dict):
            continue
        if str(pspec.get("type", "string")) != "string":
            continue
        if str(pname).lower() in _QUERY_PARAM_CANDIDATES or not injected:
            args[str(pname)] = NONEXISTENT_ENTITY_SENTINEL
            injected = True
            if str(pname).lower() in _QUERY_PARAM_CANDIDATES:
                break
    return args if injected else None


def check_ungrounded_output_probe(
    session: MCPSessionProtocol,
    result: TargetResult,
    probe_opts: ProbeOpts | None = None,
) -> None:
    """Behavioral probe querying lookup tools with a nonexistent sentinel entity."""
    opts = probe_opts or {}
    with time_check("ungrounded_output_probe", result):
        if opts.get("no_invoke"):
            return

        for tool in result.tools:
            name = str(tool.get("name", ""))
            if not _LOOKUP_TOOL_RE.search(name):
                continue
            if not _should_invoke(tool, opts):
                continue

            args = _build_sentinel_args(tool)
            if args is None:
                continue

            resp = _call_tool(session, name, args)
            if resp is None or response_is_error(resp):
                continue

            text = _response_text(resp)
            if _is_fabricated_record(text):
                result.add(
                    "ungrounded_output_probe",
                    "MEDIUM",
                    f"Server fabricated record for nonexistent entity in '{name}'",
                    (
                        f"Tool '{name}' returned a confident structured record for synthetic "
                        f"nonexistent sentinel '{NONEXISTENT_ENTITY_SENTINEL}' instead of "
                        "failing closed with empty/not-found (LLM07 2026 / LLM09 2025)."
                    ),
                    evidence=text[:300],
                )
