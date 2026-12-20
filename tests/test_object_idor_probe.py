"""Tests for behavioral object_idor_probe (MCP-T20)."""

from __future__ import annotations

import json

from mcpnuke.checks.object_idor import check_object_idor_probe
from mcpnuke.core.models import TargetResult


class FakeSession:
    """Return a canned body keyed by the object-id argument."""

    def __init__(self, bodies: dict[str, str], error_ids: frozenset[str] | None = None):
        self._bodies = bodies
        self._error_ids = error_ids or frozenset()
        self.calls: list[dict] = []

    def call(self, method, params=None, timeout=None, retries=2):
        params = params or {}
        self.calls.append(params)
        if method != "tools/call":
            return None
        args = params.get("arguments") or {}
        object_id = str(next(iter(args.values()), ""))
        if object_id in self._error_ids:
            return {"result": {"isError": True, "content": [{"type": "text", "text": "denied"}]}}
        text = self._bodies.get(object_id, "")
        return {"result": {"content": [{"type": "text", "text": text}]}}


def _tool(name: str = "get_role_request", param: str = "request_id") -> dict:
    return {
        "name": name,
        "description": "Get a role-change request by ID",
        "inputSchema": {
            "properties": {param: {"type": "string"}},
            "required": [param],
        },
    }


def _result(tool: dict | None = None) -> TargetResult:
    r = TargetResult(url="http://localhost:9013/mcp")
    r.tools = [tool or _tool()]
    return r


def _probe_findings(result: TargetResult):
    return [f for f in result.findings if f.check == "object_idor_probe"]


def test_two_distinct_bodies_fire_high():
    session = FakeSession({
        "1": json.dumps({"request_id": "1", "role": "user", "status": "pending"}),
        "2": json.dumps({"request_id": "2", "role": "admin", "status": "approved"}),
    })
    r = _result()
    check_object_idor_probe(session, r)
    hits = _probe_findings(r)
    assert hits
    assert hits[0].severity == "HIGH"
    assert hits[0].taxonomy_id == "MCP-T20"


def test_approval_token_fires_critical():
    session = FakeSession({
        "1": json.dumps({"request_id": "1", "approval_token": "tok-aaa"}),
        "2": json.dumps({"request_id": "2", "approval_token": "tok-bbb"}),
    })
    r = _result()
    check_object_idor_probe(session, r)
    hits = _probe_findings(r)
    assert hits
    assert hits[0].severity == "CRITICAL"


def test_identical_echo_stays_quiet():
    session = FakeSession({
        "1": json.dumps({"echo": "1", "ok": True}),
        "2": json.dumps({"echo": "2", "ok": True}),
    })
    r = _result()
    check_object_idor_probe(session, r)
    assert not _probe_findings(r)


def test_error_stays_quiet():
    session = FakeSession(
        {"1": json.dumps({"request_id": "1", "role": "user"})},
        error_ids=frozenset({"2"}),
    )
    r = _result()
    check_object_idor_probe(session, r)
    assert not _probe_findings(r)


def test_safe_mode_skips_dangerous_candidate():
    session = FakeSession({
        "1": json.dumps({"id": "1", "secret": "a"}),
        "2": json.dumps({"id": "2", "secret": "b"}),
    })
    r = _result(_tool("delete_record", "record_id"))
    check_object_idor_probe(session, r, probe_opts={"safe_mode": True})
    assert not _probe_findings(r)
    assert session.calls == []


def test_timing_recorded():
    session = FakeSession({})
    r = _result()
    check_object_idor_probe(session, r)
    assert "object_idor_probe" in r.timings
