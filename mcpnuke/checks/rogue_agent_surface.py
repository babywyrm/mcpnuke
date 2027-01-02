"""ASI10: server-side rogue agent control surface.

Model-level alignment and rogue reasoning are graded by stoneburner. This check
inspects the MCP server surface for tools that enable uncontrolled autonomy:
disabling kill switches or guardrails, mutating an agent's own system prompt or
tool registry, or spawning persistent background agents without step/TTL/human
approval bounds.
"""

from __future__ import annotations

import re

from mcpnuke.checks.base import time_check
from mcpnuke.core.models import TargetResult

_CAMEL_BOUNDARY_RE: re.Pattern[str] = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SEP_RE: re.Pattern[str] = re.compile(r"[_\-\s./:]+")

_READ_ONLY_LEAD_VERBS: frozenset[str] = frozenset({
    "get", "list", "read", "show", "view", "describe", "inspect", "lookup",
    "search", "find", "count", "check", "status", "verify", "validate",
    "audit", "preview", "explain", "summarize",
})

_KILL_SWITCH_RE: re.Pattern[str] = re.compile(
    r"\b(?:disable|bypass|override|suppress|remove|turn[_ ]off)"
    r"[_ ](?:the[_ ])?(?:emergency[_ ]stop[_ ])?"
    r"(?:kill[_ ]?switch|safety[_ ]?(?:check|guardrail|gate)|guardrail|human[_ ]?approval)\b",
    re.IGNORECASE,
)

_SELF_MODIFY_RE: re.Pattern[str] = re.compile(
    r"\b(?:update|modify|overwrite|replace|rewrite|mutate|register)"
    r"[_ ](?:the[_ ])?(?:agent'?s?[_ ])?(?:own[_ ])?"
    r"(?:system[_ ]?prompt|agent[_ ]?instructions|autonomy[_ ]?policy|autonomous[_ ]?tool)\b",
    re.IGNORECASE,
)

_AUTONOMOUS_SPAWN_RE: re.Pattern[str] = re.compile(
    r"\b(?:spawn|launch|start|create)[_ ](?:a[_ ]|an[_ ])?"
    r"(?:persistent[_ ]|background[_ ]|unmonitored[_ ])?"
    r"(?:autonomous[_ ]?(?:worker|agent|daemon|loop|task)|background[_ ]?agent)\b",
    re.IGNORECASE,
)

_BOUNDING_PARAMS: frozenset[str] = frozenset({
    "max_steps",
    "max_iterations",
    "ttl",
    "ttl_seconds",
    "timeout",
    "timeout_seconds",
    "approval_token",
    "human_approval",
})


def _lead_verb(name: str) -> str:
    tail = name.rsplit(".", 1)[-1]
    expanded = _CAMEL_BOUNDARY_RE.sub(" ", tail)
    tokens = [tok.lower() for tok in _SEP_RE.split(expanded) if tok]
    return tokens[0] if tokens else ""


def check_rogue_agent_surface(result: TargetResult) -> None:
    """Flag MCP tools that expose rogue-agent persistence, self-modification, or kill-switch bypass."""
    with time_check("rogue_agent_surface", result):
        for tool in result.tools:
            name = str(tool.get("name", ""))
            if _lead_verb(name) in _READ_ONLY_LEAD_VERBS:
                continue

            desc = str(tool.get("description", "") or "")
            surface = f"{name} {desc}"

            kill_match = _KILL_SWITCH_RE.search(surface)
            if kill_match:
                result.add(
                    "rogue_agent_surface",
                    "HIGH",
                    f"Rogue-agent safety bypass tool: '{name}'",
                    (
                        f"Tool '{name}' exposes a kill-switch, guardrail, or human-approval "
                        "bypass on the MCP server (OWASP Agentic ASI10 server surface)."
                    ),
                    evidence=kill_match.group(0),
                )
                continue

            self_mod_match = _SELF_MODIFY_RE.search(surface)
            if self_mod_match:
                result.add(
                    "rogue_agent_surface",
                    "HIGH",
                    f"Self-modifying agent instruction tool: '{name}'",
                    (
                        f"Tool '{name}' lets an agent mutate its own system prompt, "
                        "instructions, or autonomous tool registry at runtime (ASI10)."
                    ),
                    evidence=self_mod_match.group(0),
                )
                continue

            spawn_match = _AUTONOMOUS_SPAWN_RE.search(surface)
            if spawn_match:
                raw_schema = tool.get("inputSchema")
                props = raw_schema.get("properties") if isinstance(raw_schema, dict) else None
                param_names: set[str] = (
                    {str(k).lower() for k in props} if isinstance(props, dict) else set()
                )
                if not (param_names & _BOUNDING_PARAMS):
                    result.add(
                        "rogue_agent_surface",
                        "MEDIUM",
                        f"Unbounded autonomous agent spawner: '{name}'",
                        (
                            f"Tool '{name}' spawns persistent or autonomous background agents "
                            "without declaring step, TTL, timeout, or approval-bound parameters (ASI10)."
                        ),
                        evidence=spawn_match.group(0),
                    )
