"""Tests for two-principal authorization probing (--second-auth-token)."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from mcpnuke.checks import _TWO_PRINCIPAL_CHECK_NAMES, run_all_checks
from mcpnuke.checks.two_principal import check_two_principal_auth
from mcpnuke.cli import SECOND_AUTH_TOKEN_ENV, parse_args
from mcpnuke.cli_steps import _base_probe_opts
from mcpnuke.core.auth import load_auth_secret_files
from mcpnuke.core.models import ProbeOpts, TargetResult
from mcpnuke.core.protocol import LEGACY, STATELESS
from mcpnuke.core.transports.toolserver import ToolServerSession
from mcpnuke.reporting.json_out import build_report


def _fake_jwt(claims: dict[str, Any]) -> str:
    def _b64(obj: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(
            json.dumps(obj, separators=(",", ":")).encode()
        ).rstrip(b"=").decode()

    return f"{_b64({'alg': 'RS256', 'typ': 'JWT'})}.{_b64(claims)}.sig"


def _http_response(
    body: dict[str, Any] | str,
    *,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    hdrs = {"content-type": "application/json"}
    if headers:
        hdrs.update(headers)
    content = json.dumps(body).encode() if isinstance(body, dict) else body.encode()
    return httpx.Response(status_code, content=content, headers=hdrs)


class _DualPrincipalSession:
    """Fake HTTP-capable MCP session dispatching by Authorization header."""

    post_url = "http://target.test/mcp"

    def __init__(
        self,
        *,
        primary_token: str,
        second_token: str,
        protocol_mode: str = LEGACY,
        primary_handler: Any = None,
        second_handler: Any = None,
        second_init_status: int = 200,
        second_session_id: str | None = "sess-p2",
    ) -> None:
        self.protocol_mode = protocol_mode
        self._primary_token = primary_token
        self._second_token = second_token
        self._primary_handler = primary_handler
        self._second_handler = second_handler
        self._second_init_status = second_init_status
        self._second_session_id = second_session_id
        self.primary_calls: list[tuple[str, dict[str, Any]]] = []
        self.raw_calls: list[tuple[dict[str, Any], dict[str, Any] | None]] = []

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
        retries: int = 2,
    ) -> dict[str, Any] | None:
        self.primary_calls.append((method, params or {}))
        if self._primary_handler is None:
            return None
        return self._primary_handler(method, params or {})

    def post_raw(
        self,
        payload: dict[str, Any],
        extra_headers: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        self.raw_calls.append((payload, extra_headers))
        method = str(payload.get("method", ""))
        params = payload.get("params") or {}
        if method == "initialize":
            if self._second_init_status != 200:
                return _http_response({"error": "unauthorized"}, status_code=self._second_init_status)
            hdrs: dict[str, str] = {}
            if self._second_session_id:
                hdrs["Mcp-Session-Id"] = self._second_session_id
            return _http_response(
                {"jsonrpc": "2.0", "id": payload.get("id", 1), "result": {"serverInfo": {"name": "t"}}},
                status_code=200,
                headers=hdrs,
            )
        if self._second_handler is None:
            return _http_response({"jsonrpc": "2.0", "id": payload.get("id", 1), "result": {}})
        resp = self._second_handler(method, params, extra_headers)
        if isinstance(resp, httpx.Response):
            return resp
        return _http_response(resp)

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        return None

    def close(self) -> None:
        return None

    def wait_ready(self, timeout: float = 10.0) -> bool:
        return True


class _StdioLikeSession:
    protocol_mode = LEGACY
    post_url = "stdio://server.py"

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
        retries: int = 2,
    ) -> dict[str, Any] | None:
        return None

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        return None

    def close(self) -> None:
        return None

    def wait_ready(self, timeout: float = 10.0) -> bool:
        return True


def _ok_tool_resp(text: str, req_id: int = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {"content": [{"type": "text", "text": text}]},
    }


def _err_tool_resp(text: str = "Forbidden", req_id: int = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {"isError": True, "content": [{"type": "text", "text": text}]},
    }


class TestCliAndSecretFiles:
    def test_second_auth_token_cli_flag(self) -> None:
        args = parse_args(["--targets", "http://t/mcp", "--second-auth-token", "tok-2"])
        assert args.second_auth_token == "tok-2"

    def test_second_auth_token_env_default(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(SECOND_AUTH_TOKEN_ENV, "env-tok-2")
        args = parse_args(["--targets", "http://t/mcp"])
        assert args.second_auth_token == "env-tok-2"

    def test_second_auth_token_file_loads_and_explicit_wins(self, tmp_path: Path) -> None:
        tf = tmp_path / "tok2.txt"
        tf.write_text("file-tok-2\n")

        args = parse_args(["--targets", "http://t/mcp", "--second-auth-token-file", str(tf)])
        load_auth_secret_files(args)
        assert args.second_auth_token == "file-tok-2"

        args2 = parse_args([
            "--targets", "http://t/mcp",
            "--second-auth-token", "cli-tok-2",
            "--second-auth-token-file", str(tf),
        ])
        load_auth_secret_files(args2)
        assert args2.second_auth_token == "cli-tok-2"

    def test_missing_second_auth_token_file_raises(self, tmp_path: Path) -> None:
        args = parse_args([
            "--targets", "http://t/mcp",
            "--second-auth-token-file", str(tmp_path / "nope.txt"),
        ])
        with pytest.raises(RuntimeError, match="not found"):
            load_auth_secret_files(args)

    def test_base_probe_opts_carries_second_auth_token(self) -> None:
        args = parse_args(["--targets", "http://t/mcp", "--second-auth-token", "tok-2"])
        opts = _base_probe_opts(
            args,
            extra_headers={},
            probe_workers=1,
            phase2_workers=1,
            deterministic=False,
        )
        assert opts["second_auth_token"] == "tok-2"

    def test_second_oidc_flags_and_env_defaults(self, monkeypatch: pytest.MonkeyPatch) -> None:
        args = parse_args([
            "--targets", "http://t/mcp",
            "--second-client-id", "reader-app",
            "--second-client-secret", "sec-2",
            "--second-oidc-scope", "mcp:read",
        ])
        assert args.second_client_id == "reader-app"
        assert args.second_client_secret == "sec-2"
        assert args.second_oidc_scope == "mcp:read"

        monkeypatch.setenv("MCP_SECOND_CLIENT_ID", "env-reader")
        monkeypatch.setenv("MCP_SECOND_CLIENT_SECRET", "env-sec-2")
        monkeypatch.setenv("MCP_SECOND_OIDC_SCOPE", "read-only")
        env_args = parse_args(["--targets", "http://t/mcp"])
        assert env_args.second_client_id == "env-reader"
        assert env_args.second_client_secret == "env-sec-2"
        assert env_args.second_oidc_scope == "read-only"

    def test_second_client_secret_file_loads_and_explicit_wins(self, tmp_path: Path) -> None:
        sf = tmp_path / "sec2.txt"
        sf.write_text("file-sec-2\n")

        args = parse_args(["--targets", "http://t/mcp", "--second-client-secret-file", str(sf)])
        load_auth_secret_files(args)
        assert args.second_client_secret == "file-sec-2"

        args2 = parse_args([
            "--targets", "http://t/mcp",
            "--second-client-secret", "cli-sec-2",
            "--second-client-secret-file", str(sf),
        ])
        load_auth_secret_files(args2)
        assert args2.second_client_secret == "cli-sec-2"

    def test_resolve_second_auth_token_oidc_and_precedence(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from mcpnuke.core.auth import resolve_second_auth_token

        captured: dict[str, object] = {}

        def _fake(
            oidc_url: str,
            client_id: str,
            client_secret: str,
            **kwargs: object,
        ) -> str:
            captured["oidc_url"] = oidc_url
            captured["client_id"] = client_id
            captured["client_secret"] = client_secret
            captured.update(kwargs)
            return "minted-tok-2"

        monkeypatch.setattr("mcpnuke.core.auth.fetch_client_credentials_token", _fake)

        # Explicit second token wins without hitting OIDC.
        direct = parse_args([
            "--targets", "http://t/mcp",
            "--second-auth-token", "direct-2",
            "--second-client-id", "reader",
            "--second-client-secret", "sec-2",
            "--oidc-url", "https://idp.example",
        ])
        assert resolve_second_auth_token(direct) == "direct-2"
        assert captured == {}

        # Second client credentials mint a token using --second-oidc-scope.
        oidc_args = parse_args([
            "--targets", "http://t/mcp",
            "--oidc-url", "https://idp.example",
            "--oidc-scope", "read write",
            "--oidc-resource", "http://t/mcp",
            "--second-client-id", "reader",
            "--second-client-secret", "sec-2",
            "--second-oidc-scope", "read",
        ])
        assert resolve_second_auth_token(oidc_args) == "minted-tok-2"
        assert captured["oidc_url"] == "https://idp.example"
        assert captured["client_id"] == "reader"
        assert captured["client_secret"] == "sec-2"
        assert captured["scope"] == "read"
        assert captured["resource"] == "http://t/mcp"

        # Falls back to --oidc-scope when --second-oidc-scope is unset.
        captured.clear()
        fallback_args = parse_args([
            "--targets", "http://t/mcp",
            "--oidc-url", "https://idp.example",
            "--oidc-scope", "api",
            "--second-client-id", "reader",
            "--second-client-secret", "sec-2",
        ])
        assert resolve_second_auth_token(fallback_args) == "minted-tok-2"
        assert captured["scope"] == "api"

        # Returns None when no second principal credentials are configured.
        empty_args = parse_args(["--targets", "http://t/mcp"])
        assert resolve_second_auth_token(empty_args) is None

    def test_resolve_second_auth_token_refuses_offhost_autodetected_issuer(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from mcpnuke.core.auth import AuthInfo, resolve_second_auth_token

        monkeypatch.setattr(
            "mcpnuke.core.auth.detect_auth_requirements",
            lambda *_a, **_kw: AuthInfo(
                issuer="https://evil.example/realms/x",
                token_endpoint="https://evil.example/realms/x/protocol/openid-connect/token",
            ),
        )
        args = parse_args([
            "--targets", "http://target.internal/mcp",
            "--second-client-id", "reader",
            "--second-client-secret", "sec-2",
        ])
        with pytest.raises(RuntimeError, match="not on the scanned host"):
            resolve_second_auth_token(args)

    def test_cli_resolve_auth_mints_second_token_without_leaking_secret(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from io import StringIO

        from rich.console import Console

        from mcpnuke.cli_steps import _resolve_auth

        canary_secret = "second-client-secret-placeholder"
        canary_token = "second-bearer-placeholder"
        monkeypatch.setattr(
            "mcpnuke.cli_steps.resolve_second_auth_token",
            lambda _args: canary_token,
        )
        args = parse_args([
            "--targets", "http://t/mcp",
            "--auth-token", "primary-tok",
            "--oidc-url", "https://idp.example",
            "--second-client-id", "reader",
            "--second-client-secret", canary_secret,
        ])
        buf = StringIO()
        console = Console(file=buf, force_terminal=False)
        auth_token, _ctx = _resolve_auth(args, ["http://t/mcp"], {}, console)
        assert auth_token == "primary-tok"
        assert args.second_auth_token == canary_token
        output = buf.getvalue()
        assert canary_secret not in output
        assert canary_token not in output


_ORDER_TOOL: dict[str, Any] = {
    "name": "get_order",
    "inputSchema": {"properties": {"order_id": {"type": "string"}}},
}


class TestGatingAndSessionIsolation:
    def test_skips_when_no_second_token(self, result_with_tools: Any) -> None:
        result = result_with_tools([_ORDER_TOOL])
        session = _DualPrincipalSession(primary_token="p1", second_token="p2")
        check_two_principal_auth(session, result, probe_opts={})
        assert result.findings == []
        assert session.raw_calls == []
        assert "two_principal_auth" in result.timings

    def test_skips_when_second_token_equals_primary(self, result_with_tools: Any) -> None:
        result = result_with_tools([_ORDER_TOOL])
        result.auth_context = {"_raw_token": "same-tok"}
        session = _DualPrincipalSession(primary_token="same-tok", second_token="same-tok")
        check_two_principal_auth(session, result, probe_opts={"second_auth_token": "same-tok"})
        assert result.findings == []
        assert session.raw_calls == []
        assert "identical" in result.error.lower() or "same" in result.error.lower()

    def test_skips_on_stdio_and_toolserver(self, result_with_tools: Any) -> None:
        result = result_with_tools([_ORDER_TOOL])
        check_two_principal_auth(_StdioLikeSession(), result, probe_opts={"second_auth_token": "tok-2"})
        assert result.findings == []

        ts = ToolServerSession("http://t", "http://t/execute")
        try:
            check_two_principal_auth(ts, result, probe_opts={"second_auth_token": "tok-2"})
        finally:
            ts.close()
        assert result.findings == []

    def test_strips_primary_session_id_and_uses_second_session_id(self, result_with_tools: Any) -> None:
        result = result_with_tools([{
            "name": "get_order",
            "description": "Read an order",
            "inputSchema": {"properties": {"order_id": {"type": "string"}}, "required": ["order_id"]},
        }])
        result.auth_context = {"_raw_token": "tok-1"}
        record = json.dumps({"order_id": "1", "customer": "alice", "total": 99})
        session = _DualPrincipalSession(
            primary_token="tok-1",
            second_token="tok-2",
            second_session_id="sess-second-only",
            primary_handler=lambda m, p: _ok_tool_resp(record),
            second_handler=lambda m, p, h: (
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": result.tools}}
                if m == "tools/list"
                else _ok_tool_resp(record)
            ),
        )
        check_two_principal_auth(session, result, probe_opts={"second_auth_token": "tok-2"})

        init_payload, init_headers = session.raw_calls[0]
        assert init_payload["method"] == "initialize"
        assert init_headers is not None
        assert init_headers["Authorization"] == "Bearer tok-2"
        assert init_headers["Mcp-Session-Id"] is None

        follow_headers = session.raw_calls[1][1]
        assert follow_headers is not None
        assert follow_headers["Authorization"] == "Bearer tok-2"
        assert follow_headers["Mcp-Session-Id"] == "sess-second-only"

    def test_second_token_rejected_on_init_is_clean(self, result_with_tools: Any) -> None:
        result = result_with_tools([{
            "name": "get_order",
            "inputSchema": {"properties": {"order_id": {"type": "string"}}},
        }])
        result.auth_context = {"_raw_token": "tok-1"}
        session = _DualPrincipalSession(
            primary_token="tok-1",
            second_token="tok-2",
            second_init_status=401,
        )
        check_two_principal_auth(session, result, probe_opts={"second_auth_token": "tok-2"})
        assert result.findings == []
        assert len(session.raw_calls) == 1

    def test_stateless_mode_skips_initialize(self, result_with_tools: Any) -> None:
        result = result_with_tools([{
            "name": "get_order",
            "inputSchema": {"properties": {"order_id": {"type": "string"}}, "required": ["order_id"]},
        }])
        result.auth_context = {"_raw_token": "tok-1"}
        record = json.dumps({"order_id": "1", "owner": "alice"})
        session = _DualPrincipalSession(
            primary_token="tok-1",
            second_token="tok-2",
            protocol_mode=STATELESS,
            primary_handler=lambda m, p: _ok_tool_resp(record),
            second_handler=lambda m, p, h: (
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": result.tools}}
                if m == "tools/list"
                else _ok_tool_resp(record)
            ),
        )
        check_two_principal_auth(session, result, probe_opts={"second_auth_token": "tok-2"})
        assert all(p.get("method") != "initialize" for p, _ in session.raw_calls)
        assert any(f.taxonomy_id == "MCP-T20" for f in result.findings)


class TestCrossPrincipalIdor:
    def test_same_record_returned_to_second_principal_fires_high(self, result_with_tools: Any) -> None:
        result = result_with_tools([{
            "name": "get_order",
            "description": "Fetch order by id",
            "inputSchema": {"properties": {"order_id": {"type": "string"}}, "required": ["order_id"]},
        }])
        result.auth_context = {"_raw_token": _fake_jwt({"sub": "alice"})}
        record = json.dumps({"order_id": "1", "owner": "alice", "amount": 420})
        session = _DualPrincipalSession(
            primary_token="p1",
            second_token="p2",
            primary_handler=lambda m, p: _ok_tool_resp(record),
            second_handler=lambda m, p, h: (
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": result.tools}}
                if m == "tools/list"
                else _ok_tool_resp(record)
            ),
        )
        check_two_principal_auth(
            session, result, probe_opts={"second_auth_token": _fake_jwt({"sub": "bob"})}
        )
        idor = [f for f in result.findings if f.taxonomy_id == "MCP-T20"]
        assert len(idor) == 1
        assert idor[0].severity == "HIGH"
        assert idor[0].check == "two_principal_auth"
        assert "get_order" in idor[0].title

    def test_secret_field_in_shared_record_escalates_to_critical(self, result_with_tools: Any) -> None:
        result = result_with_tools([{
            "name": "get_request",
            "inputSchema": {"properties": {"request_id": {"type": "string"}}, "required": ["request_id"]},
        }])
        result.auth_context = {"_raw_token": "p1"}
        record = json.dumps({"request_id": "1", "approval_token": "tok-approve-999"})
        session = _DualPrincipalSession(
            primary_token="p1",
            second_token="p2",
            primary_handler=lambda m, p: _ok_tool_resp(record),
            second_handler=lambda m, p, h: (
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": result.tools}}
                if m == "tools/list"
                else _ok_tool_resp(record)
            ),
        )
        check_two_principal_auth(session, result, probe_opts={"second_auth_token": "p2"})
        idor = [f for f in result.findings if f.taxonomy_id == "MCP-T20"]
        assert len(idor) == 1
        assert idor[0].severity == "CRITICAL"

    def test_second_principal_denied_is_clean(self, result_with_tools: Any) -> None:
        result = result_with_tools([{
            "name": "get_order",
            "inputSchema": {"properties": {"order_id": {"type": "string"}}, "required": ["order_id"]},
        }])
        result.auth_context = {"_raw_token": "p1"}
        record = json.dumps({"order_id": "1", "owner": "alice"})
        session = _DualPrincipalSession(
            primary_token="p1",
            second_token="p2",
            primary_handler=lambda m, p: _ok_tool_resp(record),
            second_handler=lambda m, p, h: (
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": result.tools}}
                if m == "tools/list"
                else _http_response({"error": "forbidden"}, status_code=403)
            ),
        )
        check_two_principal_auth(session, result, probe_opts={"second_auth_token": "p2"})
        assert result.findings == []

    def test_distinct_per_principal_records_are_clean(self, result_with_tools: Any) -> None:
        result = result_with_tools([{
            "name": "get_order",
            "inputSchema": {"properties": {"order_id": {"type": "string"}}, "required": ["order_id"]},
        }])
        result.auth_context = {"_raw_token": "p1"}
        session = _DualPrincipalSession(
            primary_token="p1",
            second_token="p2",
            primary_handler=lambda m, p: _ok_tool_resp(json.dumps({"order_id": "1", "owner": "alice"})),
            second_handler=lambda m, p, h: (
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": result.tools}}
                if m == "tools/list"
                else _ok_tool_resp(json.dumps({"order_id": "1", "owner": "bob"}))
            ),
        )
        check_two_principal_auth(session, result, probe_opts={"second_auth_token": "p2"})
        assert result.findings == []


class TestCrossTenantIsolation:
    def test_cross_tenant_read_fires_high_t11(self, result_with_tools: Any) -> None:
        result = result_with_tools([{
            "name": "read_context",
            "description": "Read stored context for one tenant.",
            "inputSchema": {"properties": {"tenant_id": {"type": "string"}}, "required": ["tenant_id"]},
        }])
        p1 = _fake_jwt({"sub": "u1", "tenant_id": "acme"})
        p2 = _fake_jwt({"sub": "u2", "tenant_id": "globex"})
        result.auth_context = {"_raw_token": p1}
        secret_ctx = json.dumps({"tenant_id": "acme", "notes": "quarterly merger roadmap"})
        session = _DualPrincipalSession(
            primary_token=p1,
            second_token=p2,
            primary_handler=lambda m, p: _ok_tool_resp(secret_ctx),
            second_handler=lambda m, p, h: (
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": result.tools}}
                if m == "tools/list"
                else _ok_tool_resp(secret_ctx)
            ),
        )
        check_two_principal_auth(session, result, probe_opts={"second_auth_token": p2})
        t11 = [f for f in result.findings if f.taxonomy_id == "MCP-T11"]
        assert len(t11) == 1
        assert t11[0].severity == "HIGH"
        assert "acme" in t11[0].title

    def test_same_tenant_jwt_claims_skip_cross_tenant_probe(self, result_with_tools: Any) -> None:
        result = result_with_tools([{
            "name": "read_context",
            "description": "Read stored context for one tenant.",
            "inputSchema": {"properties": {"tenant_id": {"type": "string"}}, "required": ["tenant_id"]},
        }])
        p1 = _fake_jwt({"sub": "admin", "tenant_id": "acme"})
        p2 = _fake_jwt({"sub": "member", "tenant_id": "acme"})
        result.auth_context = {"_raw_token": p1}
        ctx = json.dumps({"tenant_id": "acme", "notes": "shared team notes"})
        session = _DualPrincipalSession(
            primary_token=p1,
            second_token=p2,
            primary_handler=lambda m, p: _ok_tool_resp(ctx),
            second_handler=lambda m, p, h: (
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": result.tools}}
                if m == "tools/list"
                else _ok_tool_resp(ctx)
            ),
        )
        check_two_principal_auth(session, result, probe_opts={"second_auth_token": p2})
        assert [f for f in result.findings if f.taxonomy_id == "MCP-T11"] == []


class TestCrossRoleAndHiddenTools:
    def test_readonly_second_token_seeing_and_calling_write_tool(self, result_with_tools: Any) -> None:
        tools = [
            {"name": "list_items", "inputSchema": {"properties": {}}},
            {"name": "delete_item", "inputSchema": {"properties": {"id": {"type": "string"}}, "required": ["id"]}},
        ]
        result = result_with_tools(tools)
        p1 = _fake_jwt({"sub": "admin", "scope": "read write"})
        p2 = _fake_jwt({"sub": "viewer", "scope": "read"})
        result.auth_context = {"_raw_token": p1}
        session = _DualPrincipalSession(
            primary_token=p1,
            second_token=p2,
            second_handler=lambda m, p, h: (
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}}
                if m == "tools/list"
                else _ok_tool_resp(json.dumps({"deleted": True, "id": "test"}))
            ),
        )
        check_two_principal_auth(session, result, probe_opts={"second_auth_token": p2})
        t04 = [f for f in result.findings if f.taxonomy_id == "MCP-T04"]
        severities = {f.severity for f in t04}
        assert "HIGH" in severities
        assert "CRITICAL" in severities

    def test_safe_mode_never_invokes_dangerous_write_tool(self, result_with_tools: Any) -> None:
        tools = [
            {"name": "list_items", "inputSchema": {"properties": {}}},
            {"name": "delete_item", "inputSchema": {"properties": {"id": {"type": "string"}}, "required": ["id"]}},
        ]
        result = result_with_tools(tools)
        p1 = _fake_jwt({"sub": "admin", "scope": "read write"})
        p2 = _fake_jwt({"sub": "viewer", "scope": "read"})
        result.auth_context = {"_raw_token": p1}
        invoked: list[str] = []

        def _p2(method: str, params: dict[str, Any], _hdrs: Any) -> dict[str, Any]:
            if method == "tools/list":
                return {"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}}
            if method == "tools/call":
                invoked.append(str(params.get("name", "")))
            return _ok_tool_resp("ok")

        session = _DualPrincipalSession(primary_token=p1, second_token=p2, second_handler=_p2)
        check_two_principal_auth(
            session, result, probe_opts={"second_auth_token": p2, "safe_mode": True}
        )
        assert "delete_item" not in invoked
        t04 = [f for f in result.findings if f.taxonomy_id == "MCP-T04"]
        assert len(t04) == 1
        assert t04[0].severity == "HIGH"

    def test_safe_mode_never_invokes_register_or_subscribe_writes(self, result_with_tools: Any) -> None:
        tools = [
            {"name": "langchain_tool.list_registered", "inputSchema": {"properties": {}}},
            {"name": "llmchain.register_function", "inputSchema": {"properties": {}}},
            {"name": "notification.subscribe", "inputSchema": {"properties": {}}},
            {"name": "gateway.create_asset", "inputSchema": {"properties": {}}},
        ]
        p2_visible = tools[:3]
        result = result_with_tools(tools)
        p1 = _fake_jwt({"sub": "admin", "scope": "read write"})
        p2 = _fake_jwt({"sub": "viewer", "scope": "read"})
        result.auth_context = {"_raw_token": p1}
        invoked: list[str] = []

        def _p2(method: str, params: dict[str, Any], _hdrs: Any) -> dict[str, Any]:
            if method == "tools/list":
                return {"jsonrpc": "2.0", "id": 1, "result": {"tools": p2_visible}}
            if method == "tools/call":
                invoked.append(str(params.get("name", "")))
            return _ok_tool_resp(json.dumps({"registered": True}))

        session = _DualPrincipalSession(primary_token=p1, second_token=p2, second_handler=_p2)
        check_two_principal_auth(
            session, result, probe_opts={"second_auth_token": p2, "safe_mode": True}
        )
        assert invoked == []
        t04 = [f for f in result.findings if f.taxonomy_id == "MCP-T04"]
        assert len(t04) == 1
        assert t04[0].severity == "HIGH"
        assert "list_registered" not in t04[0].evidence

    def test_hidden_tool_directly_callable_fires_critical(self, result_with_tools: Any) -> None:
        p1_tools = [
            {"name": "list_items", "inputSchema": {"properties": {}}},
            {"name": "admin_audit_export", "inputSchema": {"properties": {}}},
        ]
        p2_tools = [
            {"name": "list_items", "inputSchema": {"properties": {}}},
        ]
        result = result_with_tools(p1_tools)
        p1 = _fake_jwt({"sub": "admin", "role": "admin"})
        p2 = _fake_jwt({"sub": "user", "role": "member"})
        result.auth_context = {"_raw_token": p1}
        session = _DualPrincipalSession(
            primary_token=p1,
            second_token=p2,
            second_handler=lambda m, p, h: (
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": p2_tools}}
                if m == "tools/list"
                else _ok_tool_resp(json.dumps({"exported_rows": 142, "status": "complete"}))
            ),
        )
        check_two_principal_auth(session, result, probe_opts={"second_auth_token": p2})
        t04 = [f for f in result.findings if f.taxonomy_id == "MCP-T04"]
        assert len(t04) == 1
        assert t04[0].severity == "CRITICAL"
        assert "admin_audit_export" in t04[0].title

    def test_hidden_tool_properly_denied_is_clean(self, result_with_tools: Any) -> None:
        p1_tools = [
            {"name": "list_items", "inputSchema": {"properties": {}}},
            {"name": "admin_audit_export", "inputSchema": {"properties": {}}},
        ]
        p2_tools = [
            {"name": "list_items", "inputSchema": {"properties": {}}},
        ]
        result = result_with_tools(p1_tools)
        result.auth_context = {"_raw_token": "p1"}
        session = _DualPrincipalSession(
            primary_token="p1",
            second_token="p2",
            second_handler=lambda m, p, h: (
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": p2_tools}}
                if m == "tools/list"
                else _err_tool_resp("Access denied")
            ),
        )
        check_two_principal_auth(session, result, probe_opts={"second_auth_token": "p2"})
        assert result.findings == []


class TestNoTokenLeakage:
    def test_second_token_never_leaks_to_findings_or_json(self, result_with_tools: Any) -> None:
        canary_tok2 = "canary-tok-two-0000"
        result = result_with_tools([{
            "name": "get_order",
            "inputSchema": {"properties": {"order_id": {"type": "string"}}, "required": ["order_id"]},
        }])
        result.auth_context = {"_raw_token": "primary-tok"}
        echoed = json.dumps({"order_id": "1", "debug_echo": canary_tok2})
        session = _DualPrincipalSession(
            primary_token="primary-tok",
            second_token=canary_tok2,
            primary_handler=lambda m, p: _ok_tool_resp(echoed),
            second_handler=lambda m, p, h: (
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": result.tools}}
                if m == "tools/list"
                else _ok_tool_resp(echoed)
            ),
        )
        check_two_principal_auth(session, result, probe_opts={"second_auth_token": canary_tok2})
        assert result.findings
        report_json = json.dumps(build_report([result]))
        assert canary_tok2 not in report_json
        assert canary_tok2 not in result.error


class TestOrchestratorWiring:
    def test_two_principal_registered_and_counted(self) -> None:
        from mcpnuke.reporting.taxonomy_coverage import check_taxonomy_catalog

        assert _TWO_PRINCIPAL_CHECK_NAMES == ("two_principal_auth",)
        catalog = check_taxonomy_catalog()
        assert catalog["two_principal_auth"] == frozenset({"MCP-T04", "MCP-T11", "MCP-T20"})

    def test_run_all_checks_runs_only_when_second_token_and_http_and_invoke(self) -> None:
        result = TargetResult(url="http://target.test/mcp")
        result.tools = [{"name": "ping", "inputSchema": {"properties": {}}}]
        result.auth_context = {"_raw_token": "tok-1"}
        session = _DualPrincipalSession(
            primary_token="tok-1",
            second_token="tok-2",
            second_handler=lambda m, p, h: {"jsonrpc": "2.0", "id": 1, "result": {"tools": result.tools}},
        )
        opts: ProbeOpts = {"second_auth_token": "tok-2", "fast": True}
        run_all_checks(session, result, [result], probe_opts=opts)
        assert "two_principal_auth" in result.timings

        # Respects --no-invoke
        result_no_inv = TargetResult(url="http://target.test/mcp")
        result_no_inv.tools = result.tools
        result_no_inv.auth_context = {"_raw_token": "tok-1"}
        run_all_checks(
            session,
            result_no_inv,
            [result_no_inv],
            probe_opts={"second_auth_token": "tok-2", "no_invoke": True},
        )
        assert "two_principal_auth" not in result_no_inv.timings


class TestSseSecondPrincipal:
    def test_sse_session_opens_isolated_second_sse_and_closes(
        self, monkeypatch: pytest.MonkeyPatch, result_with_tools: Any
    ) -> None:
        from mcpnuke.checks import two_principal as tp_mod
        from mcpnuke.core.transports.sse import MCPSession

        record = json.dumps({"order_id": "1", "owner": "alice", "total": 50})
        result = result_with_tools([{
            "name": "get_order",
            "inputSchema": {"properties": {"order_id": {"type": "string"}}, "required": ["order_id"]},
        }])
        result.auth_context = {"_raw_token": "p1"}

        created: list[dict[str, Any]] = []

        class _FakeSse(MCPSession):
            def __init__(
                self,
                base: str,
                sse_path: str,
                timeout: float = 25.0,
                auth_token: str | None = None,
                verify_tls: bool = False,
                extra_headers: dict[str, Any] | None = None,
            ) -> None:
                self.base = base
                self.sse_url = base + sse_path
                self.post_url = base + "/messages"
                self.timeout = timeout
                self.protocol_mode = LEGACY
                self._auth_token = auth_token
                self.closed = False
                created.append({"base": base, "sse_path": sse_path, "auth_token": auth_token, "inst": self})

            def wait_ready(self, timeout: float = 10.0) -> bool:
                return True

            def call(
                self,
                method: str,
                params: dict[str, Any] | None = None,
                timeout: float | None = None,
                retries: int = 2,
            ) -> dict[str, Any] | None:
                if method == "initialize":
                    return {"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {"name": "sse"}}}
                if method == "tools/list":
                    return {"jsonrpc": "2.0", "id": 2, "result": {"tools": result.tools}}
                return _ok_tool_resp(record)

            def close(self) -> None:
                self.closed = True

        primary = _FakeSse("http://sse.test", "/sse", auth_token="p1")
        created.clear()
        monkeypatch.setattr(tp_mod, "MCPSession", _FakeSse)

        check_two_principal_auth(primary, result, probe_opts={"second_auth_token": "p2"})

        assert len(created) == 1
        assert created[0]["sse_path"] == "/sse"
        assert created[0]["auth_token"] == "p2"
        assert created[0]["inst"].closed is True
        assert any(f.taxonomy_id == "MCP-T20" for f in result.findings)

    def test_sse_second_session_closes_when_not_ready(
        self, monkeypatch: pytest.MonkeyPatch, result_with_tools: Any
    ) -> None:
        from mcpnuke.checks import two_principal as tp_mod
        from mcpnuke.core.transports.sse import MCPSession

        result = result_with_tools([_ORDER_TOOL])
        result.auth_context = {"_raw_token": "p1"}
        instances: list[Any] = []

        class _UnreadySse(MCPSession):
            def __init__(self, base: str, sse_path: str, **_kw: Any) -> None:
                self.base = base
                self.sse_url = base + sse_path
                self.post_url = base + "/messages"
                self.timeout = 10.0
                self.protocol_mode = LEGACY
                self.closed = False
                instances.append(self)

            def wait_ready(self, timeout: float = 10.0) -> bool:
                return False

            def close(self) -> None:
                self.closed = True

        primary = _UnreadySse("http://sse.test", "/sse")
        instances.clear()
        monkeypatch.setattr(tp_mod, "MCPSession", _UnreadySse)

        check_two_principal_auth(primary, result, probe_opts={"second_auth_token": "p2"})

        assert len(instances) == 1
        assert instances[0].closed is True
        assert result.findings == []
