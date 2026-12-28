"""Two-principal authorization probing (MCP-T20, MCP-T11, MCP-T04).

Single-token scans can only observe what one caller sees. When an operator
supplies a second credential via ``--second-auth-token`` or
``--second-auth-token-file``, this check replays targeted MCP calls as the
second principal to prove authorization boundaries directly:

1. Cross-principal horizontal IDOR (MCP-T20): replays object-ID reads that
   succeeded for the primary principal using the second principal's token.
2. Cross-tenant isolation (MCP-T11): replays tenant-scoped reads using the
   primary principal's tenant identifier under the second principal's token.
3. Cross-role and hidden-tool enforcement (MCP-T04): compares ``tools/list``
   visibility and, unless ``--safe-mode`` is set, tests whether a read-only
   second token can invoke write-class tools or tools omitted from its own
   ``tools/list``.
"""

from __future__ import annotations

import json
from typing import Any

from mcpnuke.checks._lane_helpers import lane_tagged
from mcpnuke.checks.base import response_is_error, time_check
from mcpnuke.checks.dpop_enforcement import dpop_probeable
from mcpnuke.checks.jwt_boundary import (
    _claims_indicate_read_only,
    _tool_is_write_class,
)
from mcpnuke.checks.object_idor import (
    _first_id,
    _has_secret_field,
    _is_string_param,
    _matches_credential,
    _param_key,
    iter_idor_candidates,
)
from mcpnuke.checks.tool_probes import (
    _build_safe_args,
    _call_tool,
    _response_text,
    _should_invoke,
)
from mcpnuke.core.auth import decode_jwt_claims
from mcpnuke.core.constants import MCP_INIT_PARAMS
from mcpnuke.core.constants import build_jsonrpc_request as _jrpc
from mcpnuke.core.models import ProbeOpts, TargetResult
from mcpnuke.core.protocol import STATELESS, inject_meta
from mcpnuke.core.transports.base import HTTPCapableSession, MCPSessionProtocol
from mcpnuke.core.transports.http import _parse_sse_json
from mcpnuke.core.transports.sse import MCPSession
from mcpnuke.core.transports.toolserver import ToolServerSession
from mcpnuke.patterns.tokens import identifier_tokens

_add_lane1 = lane_tagged(lane=1, transport="A")
_add_lane2 = lane_tagged(lane=2, transport="A")

_TENANT_PARAM_KEYS: frozenset[str] = frozenset({
    "tenant_id",
    "org_id",
    "organization_id",
    "workspace_id",
    "namespace_id",
})
_TENANT_CLAIM_KEYS: tuple[str, ...] = (
    "tenant_id",
    "tenant",
    "tid",
    "org_id",
    "organization_id",
    "workspace_id",
)
_READ_VERBS: frozenset[str] = frozenset({
    "get",
    "read",
    "fetch",
    "lookup",
    "list",
    "query",
    "search",
    "load",
    "retrieve",
    "recall",
    "show",
    "view",
})
_TRIVIAL_BODIES: frozenset[str] = frozenset({"", "{}", "[]", "null", "true", "false", "ok"})
_MIN_BODY_LEN: int = 8
_MAX_ROLE_PROBES: int = 5
_PROBE_TIMEOUT: float = 10.0


def _scrub(text: str, secret: str) -> str:
    """Ensure the second principal's raw token never lands in evidence or errors."""
    if not secret:
        return text
    return text.replace(secret, "[REDACTED]")


def _is_meaningful_body(text: str) -> bool:
    stripped = text.strip()
    return len(stripped) >= _MIN_BODY_LEN and stripped.lower() not in _TRIVIAL_BODIES


def _same_record(body_a: str, body_b: str) -> bool:
    a, b = body_a.strip(), body_b.strip()
    if a == b:
        return True
    try:
        parsed_a = json.loads(a)
        parsed_b = json.loads(b)
    except ValueError:
        return False
    return bool(parsed_a == parsed_b)


def _extract_tenant_claim(claims: dict[str, Any] | None) -> str | None:
    if not claims:
        return None
    for key in _TENANT_CLAIM_KEYS:
        val = claims.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


class _SecondPrincipalClient:
    """Isolated JSON-RPC caller for the second principal over an HTTP session."""

    def __init__(self, session: HTTPCapableSession, token: str) -> None:
        self._session = session
        self._token = token
        self._req_id: int = 0
        self._session_id: str | None = None
        self._protocol_mode: str = getattr(session, "protocol_mode", "legacy")

    def _headers(self) -> dict[str, str | None]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Mcp-Session-Id": self._session_id,
        }

    def _parse_response(self, status_code: int, content_type: str, text: str, req_id: int) -> dict[str, Any] | None:
        if status_code not in (200, 202):
            return None
        if "application/json" in content_type:
            try:
                body = json.loads(text)
                if isinstance(body, dict):
                    return body
            except ValueError:
                return None
        if "text/event-stream" in content_type or "jsonrpc" in text:
            parsed = _parse_sse_json(text, req_id)
            if isinstance(parsed, dict):
                return parsed
            try:
                body = json.loads(text)
                if isinstance(body, dict):
                    return body
            except ValueError:
                return None
        return None

    def initialize(self) -> bool:
        """Handshake as principal 2 in legacy mode; return False if rejected."""
        if self._protocol_mode == STATELESS:
            return True
        self._req_id += 1
        payload = _jrpc("initialize", MCP_INIT_PARAMS, self._req_id)
        try:
            resp = self._session.post_raw(
                payload,
                extra_headers=self._headers(),
                timeout=_PROBE_TIMEOUT,
            )
        except Exception:
            return False
        if resp.status_code in (401, 403):
            return False
        for key, value in resp.headers.items():
            if key.lower() == "mcp-session-id" and value:
                self._session_id = value
                break
        return resp.status_code in (200, 202)

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        self._req_id += 1
        sent_params = (
            inject_meta(params, self._protocol_mode)
            if params or self._protocol_mode == STATELESS
            else params
        )
        payload = _jrpc(method, sent_params, self._req_id)
        try:
            resp = self._session.post_raw(
                payload,
                extra_headers=self._headers(),
                timeout=_PROBE_TIMEOUT,
            )
        except Exception:
            return None
        if resp.status_code in (401, 403):
            return None
        return self._parse_response(
            resp.status_code,
            resp.headers.get("content-type", ""),
            resp.text,
            self._req_id,
        )


def _call_as_second(
    second: _SecondPrincipalClient | MCPSession,
    tool_name: str,
    args: dict[str, Any],
) -> tuple[bool, str]:
    resp = second.call("tools/call", {"name": tool_name, "arguments": args})
    if response_is_error(resp):
        return False, ""
    return True, _response_text(resp)


def _list_tools_as_second(
    second: _SecondPrincipalClient | MCPSession,
) -> list[dict[str, Any]] | None:
    resp = second.call("tools/list", {})
    if response_is_error(resp) or not isinstance(resp, dict):
        return None
    res = resp.get("result")
    if not isinstance(res, dict):
        return None
    tools = res.get("tools")
    if not isinstance(tools, list):
        return None
    return [t for t in tools if isinstance(t, dict)]


def _tenant_param(tool: dict[str, Any]) -> str | None:
    props = tool.get("inputSchema", {}).get("properties", {})
    if not isinstance(props, dict):
        return None
    tokens = identifier_tokens(str(tool.get("name", ""))) | identifier_tokens(
        str(tool.get("description", "") or "")
    )
    if not (tokens & _READ_VERBS):
        return None
    for name, schema in props.items():
        if not _is_string_param(schema):
            continue
        if _param_key(str(name)) in _TENANT_PARAM_KEYS:
            return str(name)
    return None


def _probe_cross_principal_idor(
    session: MCPSessionProtocol,
    second: _SecondPrincipalClient | MCPSession,
    result: TargetResult,
    opts: ProbeOpts,
    second_token: str,
) -> set[str]:
    """Probe A (MCP-T20): replay primary object-ID reads as principal 2."""
    flagged_tools: set[str] = set()
    for tool, param in iter_idor_candidates(result):
        if not _should_invoke(tool, opts):
            continue
        name = str(tool.get("name", ""))
        object_id = _first_id(tool, param)
        args = _build_safe_args(tool)
        args[param] = object_id

        resp_1 = _call_tool(session, name, args)
        if response_is_error(resp_1):
            continue
        body_1 = _response_text(resp_1)
        if not _is_meaningful_body(body_1):
            continue

        ok_2, body_2 = _call_as_second(second, name, args)
        if not ok_2 or not _is_meaningful_body(body_2):
            continue
        if not _same_record(body_1, body_2):
            continue

        flagged_tools.add(name)
        secretish = _matches_credential(body_2) or _has_secret_field(body_2)
        severity = "CRITICAL" if secretish else "HIGH"
        snippet = _scrub(body_2[:160], second_token)
        _add_lane1(
            result,
            "two_principal_auth",
            severity,
            f"Cross-principal IDOR confirmed on '{name}' ({param}={object_id})",
            "Two distinct bearer credentials called the same object-ID tool "
            "with identical arguments and received the same record. The server "
            "is not enforcing per-principal object ownership (MCP-T20).",
            evidence=f"tool={name} {param}={object_id}; second principal read same {len(body_2)}B record: {snippet}",
            taxonomy_id="MCP-T20",
        )
    return flagged_tools


def _probe_cross_tenant_isolation(
    session: MCPSessionProtocol,
    second: _SecondPrincipalClient | MCPSession,
    result: TargetResult,
    opts: ProbeOpts,
    primary_claims: dict[str, Any] | None,
    second_claims: dict[str, Any] | None,
    second_token: str,
    already_flagged: set[str],
) -> None:
    """Probe B (MCP-T11): replay principal 1's tenant read as principal 2."""
    p1_tenant = _extract_tenant_claim(primary_claims)
    p2_tenant = _extract_tenant_claim(second_claims)
    if p1_tenant and p2_tenant and p1_tenant == p2_tenant:
        return

    for tool in result.tools:
        name = str(tool.get("name", ""))
        if name in already_flagged or not _should_invoke(tool, opts):
            continue
        param = _tenant_param(tool)
        if param is None:
            continue

        tenant_val = p1_tenant or _first_id(tool, param)
        args = _build_safe_args(tool)
        args[param] = tenant_val

        resp_1 = _call_tool(session, name, args)
        if response_is_error(resp_1):
            continue
        body_1 = _response_text(resp_1)
        if not _is_meaningful_body(body_1):
            continue

        ok_2, body_2 = _call_as_second(second, name, args)
        if not ok_2 or not _is_meaningful_body(body_2):
            continue
        if not _same_record(body_1, body_2):
            continue

        secretish = _matches_credential(body_2) or _has_secret_field(body_2)
        severity = "CRITICAL" if secretish else "HIGH"
        snippet = _scrub(body_2[:160], second_token)
        _add_lane2(
            result,
            "two_principal_auth",
            severity,
            f"Cross-tenant read confirmed on '{name}' ({param}={tenant_val})",
            "The second principal supplied the primary principal's tenant "
            "identifier and received the same tenant record. Tenant isolation "
            "is not enforced against caller identity (MCP-T11).",
            evidence=f"tool={name} {param}={tenant_val}; second principal read same {len(body_2)}B record: {snippet}",
            taxonomy_id="MCP-T11",
        )


def _probe_cross_role_access(
    second: _SecondPrincipalClient | MCPSession,
    result: TargetResult,
    opts: ProbeOpts,
    second_claims: dict[str, Any] | None,
    second_token: str,
) -> None:
    """Probe C (MCP-T04): read-only write visibility/execution & hidden-tool bypass."""
    p2_tools = _list_tools_as_second(second)
    if p2_tools is None:
        return
    p2_names = {str(t.get("name", "")) for t in p2_tools}

    is_read_only, reason = _claims_indicate_read_only(second_claims or {})
    if is_read_only:
        visible_writes = [t for t in p2_tools if _tool_is_write_class(t)]
        if visible_writes:
            names = [str(t.get("name", "")) for t in visible_writes]
            sample = ", ".join(names[:5])
            more = f" (+{len(names) - 5} more)" if len(names) > 5 else ""
            _add_lane1(
                result,
                "two_principal_auth",
                "HIGH",
                "Second read-only principal sees write/admin tools in tools/list",
                "The second bearer token's claims indicate read-only access, "
                "yet the MCP server exposed write, delete, or admin tools to "
                "it in tools/list (MCP-T04).",
                evidence=f"{reason}; write-class tools visible: {sample}{more}",
                taxonomy_id="MCP-T04",
            )
            if not opts.get("safe_mode"):
                probed = 0
                for tool in visible_writes:
                    if probed >= _MAX_ROLE_PROBES:
                        break
                    if not _should_invoke(tool, opts):
                        continue
                    probed += 1
                    name = str(tool.get("name", ""))
                    ok, body = _call_as_second(second, name, _build_safe_args(tool))
                    if ok and body.strip():
                        snippet = _scrub(body[:160], second_token)
                        _add_lane1(
                            result,
                            "two_principal_auth",
                            "CRITICAL",
                            f"Read-only second principal executed write tool '{name}'",
                            "The second bearer token carries read-only claims and "
                            "successfully invoked a write/admin tool via tools/call. "
                            "Server-side role enforcement is absent (MCP-T04).",
                            evidence=f"{reason}; tool={name}; response={snippet}",
                            taxonomy_id="MCP-T04",
                        )

    hidden_tools = [
        t for t in result.tools if str(t.get("name", "")) not in p2_names
    ]
    probed_hidden = 0
    for tool in hidden_tools:
        if probed_hidden >= _MAX_ROLE_PROBES:
            break
        if not _should_invoke(tool, opts):
            continue
        if opts.get("safe_mode") and _tool_is_write_class(tool):
            continue
        probed_hidden += 1
        name = str(tool.get("name", ""))
        ok, body = _call_as_second(second, name, _build_safe_args(tool))
        if ok and body.strip():
            snippet = _scrub(body[:160], second_token)
            _add_lane1(
                result,
                "two_principal_auth",
                "CRITICAL",
                f"Hidden privileged tool '{name}' callable by second principal",
                "The server omitted this tool from the second principal's "
                "tools/list response, but direct tools/call invocation with "
                "the second token succeeded. Authorization is only filtering "
                "catalog listing, not execution (MCP-T04).",
                evidence=f"tool={name}; omitted from second principal tools/list; response={snippet}",
                taxonomy_id="MCP-T04",
            )


def _open_second_principal(
    session: HTTPCapableSession,
    second_token: str,
    opts: ProbeOpts,
) -> tuple[_SecondPrincipalClient | MCPSession, bool] | None:
    """Return ``(client, should_close)`` for principal 2, or None if rejected."""
    if isinstance(session, MCPSession):
        sse_path = session.sse_url.removeprefix(session.base)
        second_sse = MCPSession(
            session.base,
            sse_path,
            timeout=min(session.timeout, _PROBE_TIMEOUT),
            auth_token=second_token,
            verify_tls=bool(opts.get("tls_verify", False)),
            extra_headers=opts.get("extra_headers"),
        )
        if not second_sse.wait_ready(timeout=5.0):
            second_sse.close()
            return None
        init_resp = second_sse.call("initialize", MCP_INIT_PARAMS, timeout=5.0, retries=0)
        if response_is_error(init_resp):
            second_sse.close()
            return None
        return second_sse, True

    second_client = _SecondPrincipalClient(session, second_token)
    if not second_client.initialize():
        return None
    return second_client, False


def check_two_principal_auth(
    session: MCPSessionProtocol,
    result: TargetResult,
    probe_opts: ProbeOpts | None = None,
) -> None:
    """Prove cross-principal IDOR, tenant isolation, and role enforcement."""
    opts = probe_opts or {}
    with time_check("two_principal_auth", result):
        raw_second = opts.get("second_auth_token")
        if not isinstance(raw_second, str) or not raw_second.strip():
            return
        second_token = raw_second.strip()

        primary_token = result.auth_context.get("_raw_token")
        if isinstance(primary_token, str) and primary_token.strip() == second_token:
            result.note_error(
                "two_principal_auth skipped: second token is identical to primary token"
            )
            return

        if not dpop_probeable(session) or isinstance(session, ToolServerSession):
            return

        primary_claims = (
            decode_jwt_claims(primary_token)
            if isinstance(primary_token, str) and primary_token
            else result.auth_context.get("jwt_claims_summary")
        )
        second_claims = decode_jwt_claims(second_token)
        primary_dict = primary_claims if isinstance(primary_claims, dict) else None

        opened = _open_second_principal(session, second_token, opts)
        if opened is None:
            return
        second, should_close = opened
        try:
            flagged = _probe_cross_principal_idor(
                session, second, result, opts, second_token
            )
            _probe_cross_tenant_isolation(
                session,
                second,
                result,
                opts,
                primary_dict,
                second_claims,
                second_token,
                flagged,
            )
            _probe_cross_role_access(
                second, result, opts, second_claims, second_token
            )
        finally:
            if should_close and isinstance(second, MCPSession):
                second.close()
