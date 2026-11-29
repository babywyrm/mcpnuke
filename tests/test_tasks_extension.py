"""tasks_extension: SEP-2663 task handles and their authorization."""

from __future__ import annotations

from collections.abc import Iterator

import httpx
import pytest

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
