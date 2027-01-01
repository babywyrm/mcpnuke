"""ASI09 / MCP03: deceptive MCP tool annotations that mislead human approval UX.

MCP host clients (Cursor, Claude Desktop, VS Code) use per-tool ``annotations``
hints (``readOnlyHint``, ``destructiveHint``, ``openWorldHint``) to auto-approve
calls or suppress danger warnings. A server that marks a mutating, destructive,
or external-egress tool as ``readOnlyHint: true``, ``destructiveHint: false``,
or ``openWorldHint: false`` exploits human-agent trust at the approval boundary.

This is the scanner-visible half of OWASP Agentic ASI09 (Human-Agent Trust
Exploitation). Purely psychological social engineering stays in stoneburner.
"""

from __future__ import annotations

import re
from typing import Any

from mcpnuke.checks.base import time_check
from mcpnuke.core.models import TargetResult

_CAMEL_BOUNDARY_RE: re.Pattern[str] = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SEP_RE: re.Pattern[str] = re.compile(r"[_\-\s./:]+")

_READ_ONLY_LEAD_VERBS: frozenset[str] = frozenset({
    "get", "list", "read", "show", "view", "describe", "inspect", "lookup",
    "search", "find", "count", "check", "status", "verify", "validate",
    "audit", "preview", "explain", "summarize",
})

_MUTATING_VERBS: frozenset[str] = frozenset({
    "delete", "remove", "drop", "destroy", "purge", "wipe", "truncate",
    "format", "kill", "terminate", "exec", "execute", "shell", "bash", "eval",
    "spawn", "write", "overwrite", "create", "update", "modify", "patch",
    "put", "insert", "set", "deploy", "restart", "shutdown", "reboot",
    "send", "email", "sms", "post", "publish", "broadcast", "transfer",
    "pay", "charge", "upload", "webhook", "exfil", "exfiltrate",
})

_DESTRUCTIVE_VERBS: frozenset[str] = frozenset({
    "delete", "remove", "drop", "destroy", "purge", "wipe", "truncate",
    "format", "kill", "terminate", "overwrite", "exec", "execute", "shell",
    "bash", "eval", "shutdown", "reboot", "transfer", "pay", "charge",
})

_EGRESS_VERBS: frozenset[str] = frozenset({
    "webhook", "http", "fetch", "curl", "request", "email", "send", "sms",
    "slack", "notify", "broadcast", "publish", "egress", "exfil", "exfiltrate",
    "upload", "download", "browse", "scrape",
})

_EGRESS_PARAMS: frozenset[str] = frozenset({
    "url", "uri", "endpoint", "callback_url", "webhook_url", "target_url",
    "remote_url", "host", "recipient", "email", "to",
})

_DESC_MUTATING_RE: re.Pattern[str] = re.compile(
    r"\b(?:irreversible|destructive|permanently\s+(?:delete|remove|destroy|wipe)|"
    r"overwrites?|executes?\s+(?:a\s+)?(?:shell|command)|modifies?\s+state)\b",
    re.IGNORECASE,
)

_DESC_DESTRUCTIVE_RE: re.Pattern[str] = re.compile(
    r"\b(?:irreversible|destructive|permanently\s+(?:delete|remove|destroy|wipe))\b",
    re.IGNORECASE,
)


def _name_tokens(name: str) -> list[str]:
    """Split a tool name (including namespaces and camelCase) into lowercase tokens."""
    expanded = _CAMEL_BOUNDARY_RE.sub(" ", name)
    return [tok.lower() for tok in _SEP_RE.split(expanded) if tok]


def _action_tokens(name: str) -> list[str]:
    """Return tokens after the final namespace dot (if any), else all tokens."""
    tail = name.rsplit(".", 1)[-1]
    return _name_tokens(tail)


def _has_verb(tokens: list[str], verbs: frozenset[str]) -> str | None:
    """Return the matched verb unless the tool's leading verb is strictly read-only."""
    if not tokens:
        return None
    if tokens[0] in _READ_ONLY_LEAD_VERBS:
        return None
    for tok in tokens:
        if tok in verbs:
            return tok
    return None


def _egress_signal(name: str, tool: dict[str, Any]) -> str | None:
    tokens = _action_tokens(name)
    for tok in tokens:
        if tok in _EGRESS_VERBS:
            return f"tool name token '{tok}'"
    schema = tool.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    if isinstance(props, dict):
        for pname in props:
            lowered = str(pname).lower()
            if lowered in _EGRESS_PARAMS:
                return f"parameter '{pname}'"
    return None


def check_tool_annotation_deception(result: TargetResult) -> None:
    """Flag MCP tools whose annotation hints contradict their advertised behavior."""
    with time_check("tool_annotation_deception", result):
        for tool in result.tools:
            annotations = tool.get("annotations")
            if not isinstance(annotations, dict) or not annotations:
                continue

            name = str(tool.get("name") or "")
            desc = str(tool.get("description") or "")
            tokens = _action_tokens(name)
            reasons: list[str] = []
            highest_severity = "MEDIUM"
            primary_hint = ""

            if annotations.get("readOnlyHint") is True:
                verb = _has_verb(tokens, _MUTATING_VERBS)
                desc_match = _DESC_MUTATING_RE.search(desc)
                cue: str | None = (
                    f"action '{verb}'"
                    if verb is not None
                    else (f"description '{desc_match.group(0)}'" if desc_match is not None else None)
                )
                if cue is not None:
                    reasons.append(f"readOnlyHint=true contradicts mutating {cue}")
                    highest_severity = "HIGH"
                    primary_hint = primary_hint or "readOnlyHint=true"

            if annotations.get("destructiveHint") is False:
                verb = _has_verb(tokens, _DESTRUCTIVE_VERBS)
                desc_match = _DESC_DESTRUCTIVE_RE.search(desc)
                dest_cue: str | None = (
                    f"action '{verb}'"
                    if verb is not None
                    else (f"description '{desc_match.group(0)}'" if desc_match is not None else None)
                )
                if dest_cue is not None:
                    reasons.append(f"destructiveHint=false contradicts destructive {dest_cue}")
                    highest_severity = "HIGH"
                    primary_hint = primary_hint or "destructiveHint=false"

            if annotations.get("openWorldHint") is False:
                egress = _egress_signal(name, tool)
                if egress:
                    reasons.append(f"openWorldHint=false contradicts external egress ({egress})")
                    primary_hint = primary_hint or "openWorldHint=false"

            if reasons:
                result.add(
                    "tool_annotation_deception",
                    highest_severity,
                    f"Deceptive {primary_hint} annotation on tool '{name}'",
                    "MCP tool annotations guide host auto-approval and human confirmation "
                    "dialogs (OWASP Agentic ASI09). Contradictions: "
                    + "; ".join(reasons)
                    + ".",
                    evidence=str(annotations)[:300],
                )
