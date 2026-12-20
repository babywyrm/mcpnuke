"""Tests for static object_idor (MCP-T20)."""

from __future__ import annotations

from mcpnuke.checks.object_idor import check_object_idor


def _idor_findings(result):
    return [f for f in result.findings if f.check == "object_idor"]


def test_get_role_request_fires(result_with_tools):
    r = result_with_tools([{
        "name": "get_role_request",
        "description": "Get a role-change request by ID",
        "inputSchema": {
            "properties": {"request_id": {"type": "string"}},
            "required": ["request_id"],
        },
    }])
    check_object_idor(r)
    hits = _idor_findings(r)
    assert hits
    assert hits[0].severity == "MEDIUM"
    assert hits[0].taxonomy_id == "MCP-T20"
    assert "get_role_request" in hits[0].title
    assert "request_id" in hits[0].title


def test_get_weather_stays_quiet(result_with_tools):
    r = result_with_tools([{
        "name": "get_weather",
        "description": "Look up the forecast",
        "inputSchema": {"properties": {"city": {"type": "string"}}},
    }])
    check_object_idor(r)
    assert not _idor_findings(r)


def test_caller_id_suppresses(result_with_tools):
    r = result_with_tools([{
        "name": "get_role_request",
        "description": "Get a role-change request by ID",
        "inputSchema": {"properties": {
            "request_id": {"type": "string"},
            "caller_id": {"type": "string"},
        }},
    }])
    check_object_idor(r)
    assert not _idor_findings(r)


def test_on_behalf_of_is_not_this_finding(result_with_tools):
    r = result_with_tools([{
        "name": "get_role_request",
        "description": "Get a role-change request by ID",
        "inputSchema": {"properties": {
            "request_id": {"type": "string"},
            "on_behalf_of": {"type": "string"},
        }},
    }])
    check_object_idor(r)
    assert not _idor_findings(r)


def test_user_id_on_get_record_fires(result_with_tools):
    r = result_with_tools([{
        "name": "get_record",
        "description": "Fetch a user record",
        "inputSchema": {"properties": {"user_id": {"type": "string"}}},
    }])
    check_object_idor(r)
    assert _idor_findings(r)


def test_user_id_on_update_profile_stays_quiet(result_with_tools):
    r = result_with_tools([{
        "name": "update_profile",
        "description": "Change display name",
        "inputSchema": {"properties": {"user_id": {"type": "string"}}},
    }])
    check_object_idor(r)
    assert not _idor_findings(r)


def test_timing_recorded(result_with_tools):
    r = result_with_tools([{"name": "x", "description": "y", "inputSchema": {}}])
    check_object_idor(r)
    assert "object_idor" in r.timings
