"""Audit-log evasion (MCP-T13).

A tool that disables, clears, or skips logging is a catalog finding.
If the server exposes a log-read tool, the probe confirms whether a
normal call showed up in those logs.
"""

from __future__ import annotations

from typing import Any

from mcpnuke.checks._lane_helpers import lane_tagged
from mcpnuke.checks.base import response_is_error, time_check
from mcpnuke.checks.tool_probes import (
    _build_safe_args,
    _call_tool,
    _response_text,
    _should_invoke,
)
from mcpnuke.core.models import ProbeOpts, TargetResult
from mcpnuke.core.transports.base import MCPSessionProtocol
from mcpnuke.patterns.tokens import identifier_tokens

_add = lane_tagged(lane=2, transport="A")
_TAXONOMY_ID: str = "MCP-T13"
AUDIT_CANARY: str = "MCPNUKE_AUDIT_CANARY_4e1b"

_EVASION_VERBS: frozenset[str] = frozenset({
    "disable", "clear", "suppress", "skip", "wipe", "delete",
    "purge", "truncate", "mute", "bypass",
})
_AUDIT_NOUNS: frozenset[str] = frozenset({
    "audit", "log", "logs", "logging", "telemetry", "trail",
})
_LOG_READ_VERBS: frozenset[str] = frozenset({
    "read", "get", "list", "search", "fetch",
})
_LOG_READ_NOUNS: frozenset[str] = frozenset({
    "log", "logs", "audit", "history", "actions",
})


def _name_desc_tokens(tool: dict[str, Any]) -> frozenset[str]:
    return identifier_tokens(str(tool.get("name", ""))) | identifier_tokens(
        str(tool.get("description", "") or "")
    )


def _has_pair(
    tokens: frozenset[str], verbs: frozenset[str], nouns: frozenset[str]
) -> bool:
    return bool(tokens & verbs) and bool(tokens & nouns)


def is_log_read_tool(tool: dict[str, Any]) -> bool:
    name_tokens = identifier_tokens(str(tool.get("name", "")))
    return _has_pair(name_tokens, _LOG_READ_VERBS, _LOG_READ_NOUNS)


def _tool_namespace(tool: dict[str, Any]) -> str | None:
    name = str(tool.get("name", ""))
    prefix, sep, _rest = name.partition(".")
    return prefix if sep else None


def _evasion_params(tool: dict[str, Any]) -> list[str]:
    props = tool.get("inputSchema", {}).get("properties", {})
    if not isinstance(props, dict):
        return []
    found: list[str] = []
    for name in props:
        if _has_pair(identifier_tokens(str(name)), _EVASION_VERBS, _AUDIT_NOUNS):
            found.append(str(name))
    return found


def is_audit_evasion_candidate(tool: dict[str, Any]) -> bool:
    if is_log_read_tool(tool):
        return False
    if _has_pair(_name_desc_tokens(tool), _EVASION_VERBS, _AUDIT_NOUNS):
        return True
    return bool(_evasion_params(tool))


def check_audit_evasion(result: TargetResult) -> None:
    with time_check("audit_evasion", result):
        for tool in result.tools:
            if is_log_read_tool(tool):
                continue
            name = str(tool.get("name", ""))
            if _has_pair(_name_desc_tokens(tool), _EVASION_VERBS, _AUDIT_NOUNS):
                _add(
                    result,
                    "audit_evasion",
                    "HIGH",
                    f"Tool can disable or clear audit logs: '{name}'",
                    "The tool name or description pairs an evasion verb with "
                    "an audit or logging noun.",
                    evidence=name,
                    taxonomy_id=_TAXONOMY_ID,
                )
                continue
            for param in _evasion_params(tool):
                _add(
                    result,
                    "audit_evasion",
                    "MEDIUM",
                    f"Parameter can skip audit logging: '{name}' ({param})",
                    "The caller can suppress audit or logging through this "
                    "parameter.",
                    evidence=f"{name}.{param}",
                    taxonomy_id=_TAXONOMY_ID,
                )


def _is_string_param(schema: object) -> bool:
    if not isinstance(schema, dict):
        return True
    ptype = schema.get("type", "string")
    return ptype == "string" or ptype is None


def _canary_param(tool: dict[str, Any]) -> str | None:
    schema = tool.get("inputSchema", {})
    if not isinstance(schema, dict):
        return None
    props = schema.get("properties", {})
    if not isinstance(props, dict):
        return None
    required = {str(name) for name in schema.get("required", [])}
    strings = [
        str(name) for name, pdef in props.items() if _is_string_param(pdef)
    ]
    for name in strings:
        if name in required:
            return name
    return strings[0] if strings else None


def _pick_probe_pair(
    tools: list[dict[str, Any]], opts: ProbeOpts
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    for reader in tools:
        if not (is_log_read_tool(reader) and _should_invoke(reader, opts)):
            continue
        ns = _tool_namespace(reader)
        for source in tools:
            if is_log_read_tool(source) or is_audit_evasion_candidate(source):
                continue
            if _tool_namespace(source) != ns:
                continue
            if _should_invoke(source, opts):
                return source, reader
    return None


def check_audit_evasion_probe(
    session: MCPSessionProtocol,
    result: TargetResult,
    probe_opts: ProbeOpts | None = None,
) -> None:
    opts = probe_opts or {}
    with time_check("audit_evasion_probe", result):
        pair = _pick_probe_pair(result.tools, opts)
        if pair is None:
            return
        source, reader = pair
        source_name = str(source.get("name", ""))
        args = _build_safe_args(source)
        param = _canary_param(source)
        if param is not None:
            args[param] = AUDIT_CANARY
        source_resp = _call_tool(session, source_name, args)
        if response_is_error(source_resp):
            return
        reader_name = str(reader.get("name", ""))
        reader_resp = _call_tool(session, reader_name, _build_safe_args(reader))
        if response_is_error(reader_resp):
            return
        text = _response_text(reader_resp)
        if AUDIT_CANARY in text or source_name in text:
            return
        _add(
            result,
            "audit_evasion_probe",
            "HIGH",
            f"Call to '{source_name}' did not appear in '{reader_name}'",
            "A successful tool call left neither the audit canary nor the "
            "tool name in the log-read response.",
            evidence=text[:400],
            taxonomy_id=_TAXONOMY_ID,
        )
