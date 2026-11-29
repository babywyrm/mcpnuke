"""tasks_extension: SEP-2663 task handles and their authorization."""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from mcpnuke.checks.tasks_extension import _guessable_reason, check_tasks_extension
from mcpnuke.core.enumerator import enumerate_server
from mcpnuke.core.models import Finding, TargetResult
from mcpnuke.core.protocol import LEGACY, STATELESS
from mcpnuke.core.session import detect_transport
from tests.owasp_lab import start_owasp_lab
from tests.owasp_lab.server import OwaspLab
from tests.reference_target import start_reference_server
from tests.reference_target.server import ReferenceServer

_EXT = "io.modelcontextprotocol/tasks"
_DECLARED = {"io.modelcontextprotocol/clientCapabilities": {"extensions": {_EXT: {}}}}


def _rpc(url: str, method: str, params: dict[str, object]) -> dict[str, object]:
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    return httpx.post(url, json=body, timeout=5).json()


def _authed(server: ReferenceServer, method: str, params: dict[str, object]) -> httpx.Response:
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    return httpx.post(server.url, json=body, headers={"Authorization": f"Bearer {server.token}"}, timeout=5)


@pytest.fixture
def owasp_lab() -> Iterator[OwaspLab]:
    lab = start_owasp_lab()
    yield lab
    lab.stop()


@pytest.fixture
def reference() -> Iterator[ReferenceServer]:
    server = start_reference_server()
    yield server
    server.stop()


class TestOwaspLabTasks:
    def test_discover_advertises_the_extension(self, owasp_lab: OwaspLab) -> None:
        caps = _rpc(owasp_lab.url, "server/discover", {"_meta": {}})["result"]["capabilities"]
        assert _EXT in caps["extensions"]

    def test_stateless_call_returns_sequential_tasks(self, owasp_lab: OwaspLab) -> None:
        params = {"name": "show_token", "arguments": {}, "_meta": {}}
        first = _rpc(owasp_lab.url, "tools/call", params)["result"]
        second = _rpc(owasp_lab.url, "tools/call", params)["result"]
        assert (first["resultType"], first["taskId"], second["taskId"]) == ("task", "task-1", "task-2")

    def test_legacy_call_is_unchanged(self, owasp_lab: OwaspLab) -> None:
        result = _rpc(owasp_lab.url, "tools/call", {"name": "show_token", "arguments": {}})["result"]
        assert "resultType" not in result

    def test_task_methods_and_list_answer(self, owasp_lab: OwaspLab) -> None:
        tid = _rpc(owasp_lab.url, "tools/call", {"name": "show_token", "_meta": {}})["result"]["taskId"]
        assert _rpc(owasp_lab.url, "tasks/get", {"taskId": tid})["result"]["status"] == "working"
        assert "result" in _rpc(owasp_lab.url, "tasks/cancel", {"taskId": tid})
        assert owasp_lab.tasks == {tid: "cancelled"}
        assert _rpc(owasp_lab.url, "tasks/list", {})["result"]["tasks"] == [{"taskId": tid, "status": "cancelled"}]

    def test_unknown_task_is_an_error(self, owasp_lab: OwaspLab) -> None:
        assert "error" in _rpc(owasp_lab.url, "tasks/get", {"taskId": "nope"})


class TestReferenceTargetTasks:
    def test_discover_advertises_the_extension(self, reference: ReferenceServer) -> None:
        caps = _authed(reference, "server/discover", {}).json()["result"]["capabilities"]
        assert _EXT in caps["extensions"]

    def test_task_only_when_declared(self, reference: ReferenceServer) -> None:
        plain = {"name": "docs.search", "arguments": {"query": "x"}}
        assert "resultType" not in _authed(reference, "tools/call", plain).json()["result"]
        task = _authed(reference, "tools/call", {**plain, "_meta": _DECLARED}).json()["result"]
        assert task["resultType"] == "task"
        assert len(task["taskId"]) >= 32

    def test_task_methods_need_the_token(self, reference: ReferenceServer) -> None:
        params = {"name": "docs.search", "arguments": {"query": "x"}, "_meta": _DECLARED}
        tid = _authed(reference, "tools/call", params).json()["result"]["taskId"]
        body = {"jsonrpc": "2.0", "id": 1, "method": "tasks/get", "params": {"taskId": tid}}
        assert httpx.post(reference.url, json=body, timeout=5).status_code == 401
        assert "result" in _authed(reference, "tasks/cancel", {"taskId": tid}).json()
        assert reference.tasks == {tid: "cancelled"}

    def test_tasks_list_is_not_served(self, reference: ReferenceServer) -> None:
        assert "error" in _authed(reference, "tasks/list", {}).json()


class TestGuessableReason:
    @pytest.mark.parametrize(
        ("ids", "phrase"),
        [
            (["1", "2"], "all digits"),
            (["task-1", "task-2"], "shorter than 16"),
            (["6fa459ea-ee8a-11ca-8e3c-0242ac130003"], "UUIDv1"),
            (["job-1764300000123-abcdef"], "Unix timestamp"),
            (["task-000000000000041", "task-000000000000042"], "trailing number"),
        ],
    )
    def test_flags_guessable_ids(self, ids: list[str], phrase: str) -> None:
        assert phrase in _guessable_reason(ids)

    def test_random_tokens_pass(self) -> None:
        assert _guessable_reason([secrets.token_urlsafe(24), secrets.token_urlsafe(24)]) == ""

    def test_uuid4_passes(self) -> None:
        assert _guessable_reason([str(uuid.uuid4()), str(uuid.uuid4())]) == ""

    def test_digit_run_inside_hex_is_not_a_timestamp(self) -> None:
        """About 1 in 2,500 random UUIDv4s holds a 10-digit run between hex
        letters. Only a run standing alone between delimiters is a timestamp."""
        assert _guessable_reason(["0b1f6c3e-8d2a-4f5b-9c7e-1764300000ab"]) == ""

    def test_no_ids_pass(self) -> None:
        assert _guessable_reason([]) == ""


_TOKEN = "synthetic-scan-token"


def _scan(url: str, token: str | None) -> TargetResult:
    session = detect_transport(url, auth_token=token)
    assert session is not None
    result = TargetResult(url=url, auth_context={"_raw_token": token} if token else {})
    enumerate_server(session, result, protocol_mode=STATELESS)
    try:
        check_tasks_extension(session, result)
    finally:
        session.close()
    return result


def _hits(result: TargetResult) -> list[Finding]:
    return [f for f in result.findings if f.check == "tasks_extension"]


class _Recorder:
    """Session double: records methods, answers from *replies*."""

    def __init__(self, mode: str = STATELESS, replies: dict[str, dict[str, Any]] | None = None) -> None:
        self.protocol_mode = mode
        self.calls: list[str] = []
        self.replies = replies or {}

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
        retries: int = 2,
    ) -> dict[str, Any] | None:
        self.calls.append(method)
        return self.replies.get(method)

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        self.calls.append(f"notify:{method}")

    def close(self) -> None:
        return None

    def wait_ready(self, timeout: float = 10.0) -> bool:
        return True


_SAFE_TOOL = {
    "name": "docs.search",
    "description": "Search docs.",
    "inputSchema": {"type": "object", "properties": {}},
}
_ADVERTISED = {"capabilities": {"extensions": {_EXT: {}}}}


def _stateless_result(tools: list[dict[str, Any]], server_info: dict[str, Any] | None = None) -> TargetResult:
    result = TargetResult(url="http://t/mcp", protocol_mode=STATELESS, server_info=server_info or {})
    result.tools = tools
    return result


class TestAgainstTheLabs:
    def test_owasp_lab_fires_all_four(self, owasp_lab: OwaspLab) -> None:
        hits = _hits(_scan(owasp_lab.url, _TOKEN))
        assert sorted(f.severity for f in hits) == ["CRITICAL", "HIGH", "MEDIUM", "MEDIUM"]
        assert {f.taxonomy_id for f in hits if f.severity in ("CRITICAL", "HIGH")} == {"MCP-T11"}

    def test_anonymous_finding_names_every_task_method(self, owasp_lab: OwaspLab) -> None:
        critical = next(f for f in _hits(_scan(owasp_lab.url, _TOKEN)) if f.severity == "CRITICAL")
        for method in ("tasks/get", "tasks/update", "tasks/cancel"):
            assert method in critical.evidence

    def test_anonymous_scan_skips_the_auth_probe(self, owasp_lab: OwaspLab) -> None:
        hits = _hits(_scan(owasp_lab.url, None))
        assert sorted(f.severity for f in hits) == ["HIGH", "MEDIUM", "MEDIUM"]

    def test_reference_target_is_quiet(self, reference: ReferenceServer) -> None:
        assert _hits(_scan(reference.url, reference.token)) == []

    def test_scanner_tasks_are_cancelled(self, owasp_lab: OwaspLab, reference: ReferenceServer) -> None:
        _scan(owasp_lab.url, _TOKEN)
        _scan(reference.url, reference.token)
        assert len(owasp_lab.tasks) == 3 and set(owasp_lab.tasks.values()) == {"cancelled"}
        assert len(reference.tasks) == 2 and set(reference.tasks.values()) == {"cancelled"}

    def test_timing_recorded(self, reference: ReferenceServer) -> None:
        assert "tasks_extension" in _scan(reference.url, reference.token).timings


class TestGate:
    def test_legacy_mode_makes_no_call(self) -> None:
        session = _Recorder(mode=LEGACY)
        result = _stateless_result([_SAFE_TOOL], _ADVERTISED)
        result.protocol_mode = LEGACY
        check_tasks_extension(session, result)
        assert session.calls == []

    def test_no_invoke_makes_no_call(self) -> None:
        session = _Recorder()
        check_tasks_extension(session, _stateless_result([_SAFE_TOOL], _ADVERTISED), {"no_invoke": True})
        assert session.calls == []

    def test_no_safe_tool_makes_no_call(self) -> None:
        session = _Recorder()
        danger = {"name": "exec_shell", "description": "Run a shell.", "inputSchema": {}}
        check_tasks_extension(session, _stateless_result([danger], _ADVERTISED))
        assert session.calls == []

    def test_unadvertised_server_gets_one_plain_call(self) -> None:
        session = _Recorder()
        check_tasks_extension(session, _stateless_result([_SAFE_TOOL]))
        assert session.calls == ["tools/call"]
