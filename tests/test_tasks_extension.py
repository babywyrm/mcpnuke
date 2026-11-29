"""tasks_extension: SEP-2663 task handles and their authorization."""

from __future__ import annotations

from collections.abc import Iterator

import httpx
import pytest

from tests.owasp_lab import start_owasp_lab
from tests.owasp_lab.server import OwaspLab

_EXT = "io.modelcontextprotocol/tasks"


def _rpc(url: str, method: str, params: dict[str, object]) -> dict[str, object]:
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    return httpx.post(url, json=body, timeout=5).json()


@pytest.fixture
def owasp_lab() -> Iterator[OwaspLab]:
    lab = start_owasp_lab()
    yield lab
    lab.stop()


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
