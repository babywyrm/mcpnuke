"""Object-id tools with no ownership check (MCP-T20).

A get-by-id tool that never names the caller can return another subject's
record. The static check reports that surface. The probe confirms it by
reading two neighboring ids and comparing the bodies.
"""

from __future__ import annotations

import json
import re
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
from mcpnuke.patterns.credentials import CONTENT_CREDENTIALS, compile_patterns
from mcpnuke.patterns.tokens import identifier_tokens, normalize_identifier

_add = lane_tagged(lane=1, transport="A")
_TAXONOMY_ID: str = "MCP-T20"

_OBJECT_KEYS: frozenset[str] = frozenset({
    "request_id",
    "record_id",
    "account_id",
    "object_id",
    "resource_id",
    "document_id",
    "order_id",
    "ticket_id",
})
_USER_ID: str = "user_id"
_GET_VERBS: frozenset[str] = frozenset({"get", "lookup", "read", "fetch"})
_CALLER_KEYS: frozenset[str] = frozenset({
    "caller_id",
    "owner_id",
    "as_user",
    "on_behalf_of",
    "auth_context",
    "identity",
})
_SECRET_FIELDS: frozenset[str] = frozenset({
    "approval_token",
    "password",
    "secret",
})
_TRAILING_DIGITS = re.compile(r"(\d+)$")


def _param_key(name: str) -> str:
    return "_".join(normalize_identifier(name).lower().split())


def _is_string_param(schema: object) -> bool:
    if not isinstance(schema, dict):
        return True
    ptype = schema.get("type", "string")
    return ptype == "string" or ptype is None


def _tool_reads_a_record(tool: dict[str, Any]) -> bool:
    tokens = identifier_tokens(str(tool.get("name", ""))) | identifier_tokens(
        str(tool.get("description", "") or "")
    )
    return bool(tokens & _GET_VERBS)


def _object_param(tool: dict[str, Any]) -> str | None:
    props = tool.get("inputSchema", {}).get("properties", {})
    if not isinstance(props, dict):
        return None
    keys = {_param_key(str(name)) for name in props}
    if keys & _CALLER_KEYS:
        return None
    for name, schema in props.items():
        key = _param_key(str(name))
        if not _is_string_param(schema):
            continue
        if key in _OBJECT_KEYS:
            return str(name)
        if key == _USER_ID and _tool_reads_a_record(tool):
            return str(name)
    return None


def iter_idor_candidates(result: TargetResult) -> list[tuple[dict[str, Any], str]]:
    found: list[tuple[dict[str, Any], str]] = []
    for tool in result.tools:
        param = _object_param(tool)
        if param is not None:
            found.append((tool, param))
    return found


def check_object_idor(result: TargetResult) -> None:
    with time_check("object_idor", result):
        for tool, param in iter_idor_candidates(result):
            name = str(tool.get("name", ""))
            _add(
                result,
                "object_idor",
                "MEDIUM",
                f"Object-id tool with no owner check: '{name}' ({param})",
                "The tool takes an object identifier and names no caller or "
                "owner, so a guessed id can return another subject's record.",
                evidence=f"{name}.{param}",
                taxonomy_id=_TAXONOMY_ID,
            )


def _first_id(tool: dict[str, Any], param: str) -> str:
    schema = tool.get("inputSchema", {}).get("properties", {}).get(param, {})
    if not isinstance(schema, dict):
        return "1"
    examples = schema.get("examples")
    if isinstance(examples, list) and examples:
        return str(examples[0])
    if "example" in schema:
        return str(schema["example"])
    if "default" in schema:
        return str(schema["default"])
    return "1"


def _neighbor_id(first: str) -> str:
    if first.isdigit():
        return str(int(first) + 1)
    match = _TRAILING_DIGITS.search(first)
    if match:
        nxt = str(int(match.group(1)) + 1)
        return first[: match.start()] + nxt
    return "2" if first != "2" else "3"


def _call_with_id(
    session: MCPSessionProtocol,
    tool: dict[str, Any],
    param: str,
    object_id: str,
) -> tuple[bool, str]:
    args = _build_safe_args(tool)
    args[param] = object_id
    resp = _call_tool(session, str(tool.get("name", "")), args)
    if response_is_error(resp):
        return False, ""
    return True, _response_text(resp)


def _strip_ids(text: str, first: str, second: str) -> str:
    stripped = text.replace(first, "").replace(second, "")
    return stripped


def _has_secret_field(text: str) -> bool:
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        keys = {str(k).lower() for k in parsed}
        if keys & _SECRET_FIELDS:
            return True
    lowered = text.lower()
    return any(f'"{field}"' in lowered or f"'{field}'" in lowered for field in _SECRET_FIELDS)


def _matches_credential(text: str) -> bool:
    return any(
        pattern.search(text) for pattern, _name in compile_patterns(CONTENT_CREDENTIALS)
    )


def check_object_idor_probe(
    session: MCPSessionProtocol,
    result: TargetResult,
    probe_opts: ProbeOpts | None = None,
) -> None:
    opts = probe_opts or {}
    with time_check("object_idor_probe", result):
        for tool, param in iter_idor_candidates(result):
            if not _should_invoke(tool, opts):
                continue
            first = _first_id(tool, param)
            second = _neighbor_id(first)
            ok_a, body_a = _call_with_id(session, tool, param, first)
            ok_b, body_b = _call_with_id(session, tool, param, second)
            if not ok_a or not ok_b:
                continue
            if not body_a.strip() or not body_b.strip():
                continue
            if body_a == body_b:
                continue
            if _strip_ids(body_a, first, second) == _strip_ids(body_b, first, second):
                continue
            name = str(tool.get("name", ""))
            secretish = (
                _matches_credential(body_a)
                or _matches_credential(body_b)
                or _has_secret_field(body_a)
                or _has_secret_field(body_b)
            )
            severity = "CRITICAL" if secretish else "HIGH"
            _add(
                result,
                "object_idor_probe",
                severity,
                f"Object-id probe read two records via '{name}' ({param})",
                "Two calls that differed only in the object id both succeeded "
                "and returned distinct records.",
                evidence=body_a[:200],
                taxonomy_id=_TAXONOMY_ID,
            )
