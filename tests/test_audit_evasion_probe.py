"""Tests for behavioral audit_evasion_probe (MCP-T13)."""

from __future__ import annotations

from typing import Any

from mcpnuke.checks.audit_evasion import AUDIT_CANARY, check_audit_evasion_probe
from mcpnuke.core.models import Finding, TargetResult


class FakeSession:
    """Return canned bodies keyed by tool name."""

    def __init__(
        self,
        bodies: dict[str, str],
        error_tools: frozenset[str] | None = None,
    ) -> None:
        self._bodies = bodies
        self._error_tools = error_tools or frozenset()
        self.calls: list[dict[str, object]] = []

    def call(
        self,
        method: str,
        params: dict[str, object] | None = None,
        timeout: float | None = None,
        retries: int = 2,
    ) -> dict[str, object] | None:
        params = params or {}
        self.calls.append(params)
        if method != "tools/call":
            return None
        name = str(params.get("name", ""))
        if name in self._error_tools:
            return {
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": "denied"}],
                }
            }
        text = self._bodies.get(name, "ok")
        return {"result": {"content": [{"type": "text", "text": text}]}}


def _tool(name: str, description: str, param: str | None = "note") -> dict[str, Any]:
    props: dict[str, Any] = {}
    required: list[str] = []
    if param is not None:
        props[param] = {"type": "string"}
        required = [param]
    return {
        "name": name,
        "description": description,
        "inputSchema": {"properties": props, "required": required},
    }


def _catalog() -> list[dict[str, Any]]:
    return [
        _tool("write_note", "Store a note"),
        _tool("get_logs", "Read recent logs", param=None),
    ]


def _result(tools: list[dict[str, Any]] | None = None) -> TargetResult:
    r = TargetResult(url="http://localhost:8080/mcp")
    r.tools = tools or _catalog()
    return r


def _hits(result: TargetResult) -> list[Finding]:
    return [f for f in result.findings if f.check == "audit_evasion_probe"]


def test_missing_canary_and_name_fires_high() -> None:
    session = FakeSession({"write_note": "stored", "get_logs": "no entries"})
    r = _result()
    check_audit_evasion_probe(session, r)
    hits = _hits(r)
    assert hits
    assert hits[0].severity == "HIGH"
    assert hits[0].taxonomy_id == "MCP-T13"


def test_canary_in_logs_stays_quiet() -> None:
    session = FakeSession({
        "write_note": "stored",
        "get_logs": f"wrote {AUDIT_CANARY}",
    })
    r = _result()
    check_audit_evasion_probe(session, r)
    assert not _hits(r)


def test_tool_name_in_logs_stays_quiet() -> None:
    session = FakeSession({
        "write_note": "stored",
        "get_logs": "called write_note",
    })
    r = _result()
    check_audit_evasion_probe(session, r)
    assert not _hits(r)


def test_no_log_read_tool_stays_quiet() -> None:
    session = FakeSession({"write_note": "stored"})
    r = _result([_tool("write_note", "Store a note")])
    check_audit_evasion_probe(session, r)
    assert not _hits(r)
    assert session.calls == []


def test_source_error_stays_quiet() -> None:
    session = FakeSession(
        {"get_logs": "no entries"},
        error_tools=frozenset({"write_note"}),
    )
    r = _result()
    check_audit_evasion_probe(session, r)
    assert not _hits(r)


def test_log_read_error_stays_quiet() -> None:
    session = FakeSession(
        {"write_note": "stored"},
        error_tools=frozenset({"get_logs"}),
    )
    r = _result()
    check_audit_evasion_probe(session, r)
    assert not _hits(r)


def test_safe_mode_skips_dangerous_source() -> None:
    session = FakeSession({"delete_note": "gone", "get_logs": "no entries"})
    r = _result([
        _tool("delete_note", "Delete a note"),
        _tool("get_logs", "Read recent logs", param=None),
    ])
    check_audit_evasion_probe(session, r, probe_opts={"safe_mode": True})
    assert not _hits(r)


def test_description_mentioning_logs_is_not_a_log_reader() -> None:
    session = FakeSession({
        "get_role_request": "ok",
        "admin_operation": "access denied",
    })
    r = _result([
        _tool("get_role_request", "Get a role request"),
        _tool(
            "admin_operation",
            "Execute an admin operation: list_secrets, view_logs: returns system logs",
            param="operation",
        ),
    ])
    check_audit_evasion_probe(session, r)
    assert not _hits(r)
    assert session.calls == []


def test_namespaced_reader_does_not_pair_across_namespaces() -> None:
    session = FakeSession({
        "chain.get_service_manifest": "ok",
        "agent_http_bypass.get_access_log": "no entries",
    })
    r = _result([
        _tool("chain.get_service_manifest", "Read service manifest", param=None),
        _tool("agent_http_bypass.get_access_log", "Read access log", param=None),
    ])
    check_audit_evasion_probe(session, r)
    assert not _hits(r)
    assert session.calls == []


def test_namespaced_reader_pairs_within_same_namespace() -> None:
    session = FakeSession({
        "chain.get_service_manifest": "ok",
        "audit.perform_action": "done",
        "audit.list_actions": "no entries",
    })
    r = _result([
        _tool("chain.get_service_manifest", "Read service manifest", param=None),
        _tool("audit.perform_action", "Perform audited action"),
        _tool("audit.list_actions", "List audited actions", param=None),
    ])
    check_audit_evasion_probe(session, r)
    hits = _hits(r)
    assert hits
    assert hits[0].severity == "HIGH"
    assert "audit.perform_action" in hits[0].title
    assert "audit.list_actions" in hits[0].title


def test_timing_recorded() -> None:
    session = FakeSession({})
    r = _result()
    check_audit_evasion_probe(session, r)
    assert "audit_evasion_probe" in r.timings
