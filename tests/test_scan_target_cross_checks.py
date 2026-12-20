"""Single-target scans must still run same-server cross-target checks.

CLI `--targets` with one URL and `--watch` with one URL both call
`scan_target`. Confusable names on that one server are invisible unless
that path runs `run_cross_target_checks`.
"""

from __future__ import annotations

from unittest.mock import MagicMock

from mcpnuke.core.models import TargetResult
from mcpnuke.scanner import scan_target


def test_scan_target_flags_confusable_names_on_one_server(monkeypatch) -> None:
    session = MagicMock()
    session.sse_url = ""
    session.post_url = "http://t/mcp"
    session.stream_lost = None

    def fake_detect(*_a: object, **_k: object) -> MagicMock:
        return session

    def fake_enum(_session: object, result: TargetResult, **_k: object) -> None:
        result.tools = [
            {
                "name": "get_user_role",
                "description": "Get the role of a user in the system",
                "inputSchema": {},
            },
            {
                "name": "get_user_roles",
                "description": "Get the roles of a user in the system",
                "inputSchema": {},
            },
        ]
        result.resources = []
        result.prompts = []

    monkeypatch.setattr("mcpnuke.scanner.detect_transport", fake_detect)
    monkeypatch.setattr("mcpnuke.scanner.enumerate_server", fake_enum)
    monkeypatch.setattr("mcpnuke.scanner.run_all_checks", lambda *_a, **_k: None)

    result = scan_target("http://t/mcp", [], probe_opts={"no_invoke": True})
    titles = [f.title for f in result.findings if f.check == "tool_shadowing"]
    assert any("get_user_role" in t and "get_user_roles" in t for t in titles), titles
