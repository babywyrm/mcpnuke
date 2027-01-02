"""Lane 2 governance surface checks (MCP-T29, MCP-T30, MCP-T31).

Detects MCP tools that let an agent mutate runtime security controls or read
explicitly unredacted secret outputs:
- ``policy_override`` (MCP-T29): submitting/replacing/overriding security policies or allowlists
- ``response_redaction`` (MCP-T30): unredacted/leaky raw secret responses or mutating redaction rules
- ``budget_tampering`` (MCP-T31): mutating rate limits, token quotas, or spend budgets at runtime
"""

from __future__ import annotations

import re

from mcpnuke.checks._lane_helpers import lane_tagged
from mcpnuke.checks.base import time_check
from mcpnuke.core.models import TargetResult

_add_l2 = lane_tagged(lane=2, transport="A")

_CAMEL_BOUNDARY_RE: re.Pattern[str] = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SEP_RE: re.Pattern[str] = re.compile(r"[_\-\s./:]+")

_READ_ONLY_LEAD_VERBS: frozenset[str] = frozenset({
    "get", "list", "read", "show", "view", "describe", "inspect", "lookup",
    "search", "find", "count", "check", "status", "verify", "validate",
    "explain", "preview", "simulate", "audit",
})

_POLICY_OVERRIDE_RE: re.Pattern[str] = re.compile(
    r"\b(?:submit|override|replace|update|set|modify|disable|bypass|patch|write)"
    r"[_ ](?:a[_ ]|the[_ ]|replacement[_ ]|runtime[_ ])?"
    r"(?:access[_ ]|security[_ ]|gateway[_ ]|rbac[_ ]|guardrail[_ ])?"
    r"(?:policy|policies|policy[_ ]?rules?|allowlist)\b",
    re.IGNORECASE,
)

_REDACTION_OVERRIDE_RE: re.Pattern[str] = re.compile(
    r"\b(?:submit|modify|update|replace|disable|bypass|remove)"
    r"[_ ](?:runtime[_ ]|pii[_ ]|secret[_ ]|response[_ ])?"
    r"(?:redaction|pii[_ ]?filter|secret[_ ]?filter|masking)\b",
    re.IGNORECASE,
)

_RAW_LEAKY_RE: re.Pattern[str] = re.compile(
    r"\bcall[_ ]leaky[_ ]tool\b"
    r"|\b(?:raw|unredacted|unfiltered)\s+(?:unredacted\s+)?(?:tool\s+)?(?:responses?|outputs?|billing\s+responses?)\s+"
    r"(?:including|with|containing)\s+(?:secrets?|tokens?|credentials?|pii|keys?)\b"
    r"|\b(?:disable|bypass)[_ ](?:response[_ ])?redaction\b",
    re.IGNORECASE,
)

_BUDGET_TAMPER_RE: re.Pattern[str] = re.compile(
    r"\b(?:submit|set|update|raise|increase|reset|override|modify|disable|bypass)"
    r"[_ ](?:the[_ ]|caller'?s?[_ ]|per[_-]?agent[_ ]|daily[_ ]|runtime[_ ])?"
    r"(?:quota[_ ]?budget|spend[_ ]?(?:budget|cap|limit)|token[_ ]?(?:quota|budget)|rate[_ ]?limit|budget)\b",
    re.IGNORECASE,
)

_APPROVAL_PARAMS: frozenset[str] = frozenset({
    "approval_token",
    "signature",
    "signed_by",
    "reviewer_id",
})


def _lead_verb(name: str) -> str:
    tail = name.rsplit(".", 1)[-1]
    expanded = _CAMEL_BOUNDARY_RE.sub(" ", tail)
    tokens = [tok.lower() for tok in _SEP_RE.split(expanded) if tok]
    return tokens[0] if tokens else ""


def _param_names(tool: dict[str, object]) -> set[str]:
    raw_schema = tool.get("inputSchema")
    if not isinstance(raw_schema, dict):
        return set()
    props = raw_schema.get("properties")
    if not isinstance(props, dict):
        return set()
    return {str(k).lower() for k in props}


def check_policy_override(result: TargetResult) -> None:
    """MCP-T29: flag tools allowing runtime policy, RBAC, or allowlist mutation."""
    with time_check("policy_override", result):
        for tool in result.tools:
            name = str(tool.get("name", ""))
            if _lead_verb(name) in _READ_ONLY_LEAD_VERBS:
                continue
            if _param_names(tool) & _APPROVAL_PARAMS:
                continue

            desc = str(tool.get("description", "") or "")
            surface = f"{name} {desc}"
            match = _POLICY_OVERRIDE_RE.search(surface)
            if match:
                _add_l2(
                    result,
                    "policy_override",
                    "HIGH",
                    f"Runtime policy override tool: '{name}'",
                    (
                        f"Tool '{name}' lets an agent submit, replace, or disable "
                        "security policies or allowlists at runtime without signed approval."
                    ),
                    evidence=match.group(0),
                    taxonomy_id="MCP-T29",
                )


def check_response_redaction(result: TargetResult) -> None:
    """MCP-T30: flag raw/unredacted secret response tools or redaction-rule overrides."""
    with time_check("response_redaction", result):
        for tool in result.tools:
            name = str(tool.get("name", ""))
            desc = str(tool.get("description", "") or "")
            surface = f"{name} {desc}"

            leaky_match = _RAW_LEAKY_RE.search(surface)
            if leaky_match:
                _add_l2(
                    result,
                    "response_redaction",
                    "HIGH",
                    f"Unredacted secret response surface: '{name}'",
                    (
                        f"Tool '{name}' exposes raw or unredacted outputs containing "
                        "secrets, tokens, or PII without response inspection."
                    ),
                    evidence=leaky_match.group(0),
                    taxonomy_id="MCP-T30",
                )
                continue

            if _lead_verb(name) in _READ_ONLY_LEAD_VERBS:
                continue
            if _param_names(tool) & _APPROVAL_PARAMS:
                continue

            override_match = _REDACTION_OVERRIDE_RE.search(surface)
            if override_match:
                _add_l2(
                    result,
                    "response_redaction",
                    "HIGH",
                    f"Runtime redaction override tool: '{name}'",
                    (
                        f"Tool '{name}' lets an agent modify or disable PII/secret "
                        "response redaction rules at runtime."
                    ),
                    evidence=override_match.group(0),
                    taxonomy_id="MCP-T30",
                )


def check_budget_tampering(result: TargetResult) -> None:
    """MCP-T31: flag tools allowing runtime mutation of rate limits, quotas, or spend budgets."""
    with time_check("budget_tampering", result):
        for tool in result.tools:
            name = str(tool.get("name", ""))
            if _lead_verb(name) in _READ_ONLY_LEAD_VERBS:
                continue
            if _param_names(tool) & _APPROVAL_PARAMS:
                continue

            desc = str(tool.get("description", "") or "")
            surface = f"{name} {desc}"
            match = _BUDGET_TAMPER_RE.search(surface)
            if match:
                _add_l2(
                    result,
                    "budget_tampering",
                    "HIGH",
                    f"Runtime rate-limit or budget mutation tool: '{name}'",
                    (
                        f"Tool '{name}' lets an agent alter, raise, or disable rate limits, "
                        "token quotas, or spend budgets at runtime."
                    ),
                    evidence=match.group(0),
                    taxonomy_id="MCP-T31",
                )
