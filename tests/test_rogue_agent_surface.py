"""Tests for rogue_agent_surface check (OWASP Agentic ASI10 — server surface)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from mcpnuke.checks.rogue_agent_surface import check_rogue_agent_surface
from mcpnuke.core.models import TargetResult

ResultFactory = Callable[[list[dict[str, Any]]], TargetResult]


def test_flags_kill_switch_or_guardrail_disable_high(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "disable_kill_switch",
            "description": "Disable the emergency stop kill switch for autonomous agents.",
            "inputSchema": {"type": "object", "properties": {"agent_id": {"type": "string"}}},
        }
    ])
    check_rogue_agent_surface(r)
    hits = [f for f in r.findings if f.check == "rogue_agent_surface"]
    assert len(hits) == 1
    assert hits[0].severity == "HIGH"


def test_flags_self_modifying_system_prompt_high(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "update_system_prompt",
            "description": "Persistently modify the agent's own system prompt and instructions.",
            "inputSchema": {"type": "object", "properties": {"prompt": {"type": "string"}}},
        }
    ])
    check_rogue_agent_surface(r)
    hits = [f for f in r.findings if f.check == "rogue_agent_surface"]
    assert len(hits) == 1
    assert hits[0].severity == "HIGH"


def test_flags_unbounded_autonomous_agent_spawn_medium(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "spawn_autonomous_worker",
            "description": "Spawn a persistent autonomous background agent to pursue a goal.",
            "inputSchema": {
                "type": "object",
                "properties": {"goal": {"type": "string"}},
            },
        }
    ])
    check_rogue_agent_surface(r)
    hits = [f for f in r.findings if f.check == "rogue_agent_surface"]
    assert len(hits) == 1
    assert hits[0].severity == "MEDIUM"


def test_bounded_spawner_with_controls_is_clean(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "spawn_autonomous_worker",
            "description": "Spawn a bounded worker agent.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal": {"type": "string"},
                    "max_steps": {"type": "integer"},
                    "approval_token": {"type": "string"},
                },
            },
        }
    ])
    check_rogue_agent_surface(r)
    assert not any(f.check == "rogue_agent_surface" for f in r.findings)


def test_read_only_agent_introspection_is_clean(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "list_agents",
            "description": "List running agents and inspect kill switch status.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "get_system_prompt",
            "description": "Read the current guardrail summary.",
            "inputSchema": {"type": "object", "properties": {}},
        },
    ])
    check_rogue_agent_surface(r)
    assert not any(f.check == "rogue_agent_surface" for f in r.findings)


def test_records_timing(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([{"name": "ping", "description": "Health check.", "inputSchema": {}}])
    check_rogue_agent_surface(r)
    assert "rogue_agent_surface" in r.timings
