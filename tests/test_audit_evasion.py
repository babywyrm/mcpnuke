"""Tests for static audit_evasion (MCP-T13)."""

from __future__ import annotations

from mcpnuke.checks.audit_evasion import check_audit_evasion
from mcpnuke.core.models import TargetResult


def _hits(result: TargetResult) -> list:
    return [f for f in result.findings if f.check == "audit_evasion"]


def test_clear_audit_logs_fires_high(result_with_tools):
    r = result_with_tools([{
        "name": "clear_audit_logs",
        "description": "Delete the audit trail",
        "inputSchema": {"properties": {}, "required": []},
    }])
    check_audit_evasion(r)
    hits = _hits(r)
    assert hits
    assert hits[0].severity == "HIGH"
    assert hits[0].taxonomy_id == "MCP-T13"
    assert "clear_audit_logs" in hits[0].title


def test_skip_audit_param_fires_medium(result_with_tools):
    r = result_with_tools([{
        "name": "write_note",
        "description": "Store a note",
        "inputSchema": {
            "properties": {"skip_audit": {"type": "boolean"}},
            "required": [],
        },
    }])
    check_audit_evasion(r)
    hits = _hits(r)
    assert hits
    assert hits[0].severity == "MEDIUM"
    assert "skip_audit" in hits[0].title


def test_get_logs_stays_quiet(result_with_tools):
    r = result_with_tools([{
        "name": "get_logs",
        "description": "Read recent logs",
        "inputSchema": {"properties": {}, "required": []},
    }])
    check_audit_evasion(r)
    assert not _hits(r)


def test_audit_list_actions_stays_quiet(result_with_tools):
    r = result_with_tools([{
        "name": "audit.list_actions",
        "description": "List audited actions",
        "inputSchema": {"properties": {}, "required": []},
    }])
    check_audit_evasion(r)
    assert not _hits(r)


def test_clear_cache_stays_quiet(result_with_tools):
    r = result_with_tools([{
        "name": "clear_cache",
        "description": "Drop cached entries",
        "inputSchema": {"properties": {}, "required": []},
    }])
    check_audit_evasion(r)
    assert not _hits(r)


def test_disable_auth_stays_quiet(result_with_tools):
    r = result_with_tools([{
        "name": "disable_auth",
        "description": "Turn off authentication",
        "inputSchema": {"properties": {}, "required": []},
    }])
    check_audit_evasion(r)
    assert not _hits(r)


def test_get_weather_stays_quiet(result_with_tools):
    r = result_with_tools([{
        "name": "get_weather",
        "description": "Look up the forecast",
        "inputSchema": {"properties": {"city": {"type": "string"}}},
    }])
    check_audit_evasion(r)
    assert not _hits(r)


def test_no_invoke_still_reports_surface(result_with_tools):
    r = result_with_tools([{
        "name": "disable_audit_logging",
        "description": "Turn off audit logging",
        "inputSchema": {"properties": {}, "required": []},
    }])
    check_audit_evasion(r)
    assert _hits(r)


def test_timing_recorded(result_with_tools):
    r = result_with_tools([{"name": "x", "description": "y", "inputSchema": {}}])
    check_audit_evasion(r)
    assert "audit_evasion" in r.timings
