"""MCP server enumeration: initialize, tools, resources, prompts."""

import json
import time
from collections.abc import Callable
from typing import Any

from mcpnuke.core.cache_hints import cache_fields_from_result
from mcpnuke.core.constants import MCP_INIT_PARAMS
from mcpnuke.core.models import TargetResult
from mcpnuke.core.protocol import AUTO, LEGACY, STATELESS
from mcpnuke.core.terminal import escape
from mcpnuke.core.transports.base import MCPSessionProtocol
from mcpnuke.core.transports.http import HTTPSession

DEFAULT_MAX_PAGES: int = 20

_LIST_ITEM_KEYS: dict[str, str] = {
    "tools/list": "tools",
    "resources/list": "resources",
    "prompts/list": "prompts",
}

# Fields every check reads as text. A server that sends another type gets
# it as JSON text: still scanned, never a crash.
_TEXT_FIELDS: frozenset[str] = frozenset({"name", "title", "description", "uri", "uriTemplate", "mimeType"})
# Schema parts of the wrong shape are kept here, where tool_text still sees them.
_MALFORMED_KEY: str = "x-mcpnuke-malformed"


def _as_text(value: object) -> str:
    if isinstance(value, str):
        return value
    return "" if value is None else json.dumps(value, default=str, ensure_ascii=False)


def _with_text_fields(item: dict[str, Any]) -> dict[str, Any]:
    return {k: _as_text(v) if k in _TEXT_FIELDS else v for k, v in item.items()}


def _schema(raw: object) -> dict[str, Any]:
    """An inputSchema whose properties are objects and whose required are names."""
    if not isinstance(raw, dict):
        return {_MALFORMED_KEY: [raw]}
    schema = dict(raw)
    bad: list[object] = []
    props = schema.get("properties")
    if props is not None:
        if not isinstance(props, dict):
            bad.append(props)
            props = {}
        clean: dict[str, Any] = {}
        for name, prop in props.items():
            if isinstance(prop, dict):
                clean[name] = _with_text_fields(prop)
            else:
                bad.append({name: prop})
        schema["properties"] = clean
    required = schema.get("required")
    if required is not None:
        names = [r for r in required if isinstance(r, str)] if isinstance(required, list) else []
        if names != required:
            bad.append(required)
        schema["required"] = names
    if bad:
        schema[_MALFORMED_KEY] = bad
    return schema


def _server_info(raw: object) -> dict[str, Any]:
    """The handshake result with serverInfo and capabilities as objects."""
    if not isinstance(raw, dict):
        return {_MALFORMED_KEY: [raw]}
    info = dict(raw)
    bad = [info[k] for k in ("serverInfo", "capabilities") if k in info and not isinstance(info[k], dict)]
    for k in ("serverInfo", "capabilities"):
        if not isinstance(info.get(k, {}), dict):
            info[k] = {}
    if bad:
        info[_MALFORMED_KEY] = bad
    return info


def _normalize(method: str, items: object) -> list[dict[str, Any]]:
    """The listed entries in the shapes checks read. Non-objects are dropped."""
    if not isinstance(items, list):
        return []
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        entry = _with_text_fields(item)
        if method == "tools/list":
            entry.setdefault("name", "")
            if "inputSchema" in entry:
                entry["inputSchema"] = _schema(entry["inputSchema"])
        elif method == "prompts/list":
            entry.setdefault("name", "")
            args = entry.get("arguments")
            if args is not None:
                entry["arguments"] = (
                    [_with_text_fields(a) for a in args if isinstance(a, dict)] if isinstance(args, list) else []
                )
        out.append(entry)
    return out


def _jsonrpc_error(resp: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return the JSON-RPC error object, or None if this was not an error reply."""
    if not isinstance(resp, dict):
        return None
    err = resp.get("error")
    return err if isinstance(err, dict) else None


def _error_label(err: dict[str, Any]) -> str:
    code = err.get("code", "?")
    message = err.get("message", "")
    if message:
        return f"{code} {message}"
    return str(code)


def _paginated_list(
    session: MCPSessionProtocol,
    method: str,
    max_pages: int = DEFAULT_MAX_PAGES,
    timeout: float = 15,
    retries: int = 2,
) -> tuple[list[dict[str, Any]], bool, list[dict[str, Any]]]:
    """Fetch a paginated MCP list, following nextCursor up to *max_pages*.

    Returns (items, truncated, cache_pages). cache_pages is one dict per
    response page, holding ttlMs/cacheScope when the server sent them.
    """
    item_key = _LIST_ITEM_KEYS.get(method, method.split("/")[0])
    all_items: list[dict[str, Any]] = []
    cache_pages: list[dict[str, Any]] = []
    cursor: str | None = None
    truncated = False

    for page in range(max_pages):
        params: dict[str, Any] = {}
        if cursor:
            params["cursor"] = cursor

        resp = session.call(method, params or None, timeout=timeout, retries=retries)
        if not resp or "result" not in resp:
            break

        result = resp["result"]
        if not isinstance(result, dict):
            break
        all_items.extend(_normalize(method, result.get(item_key)))
        cache_pages.append(cache_fields_from_result(result))

        cursor = result.get("nextCursor") or result.get("cursor")
        if not isinstance(cursor, str) or not cursor:
            break

        if page == max_pages - 1:
            truncated = True

    return all_items, truncated, cache_pages


def negotiate_protocol(
    session: MCPSessionProtocol,
    result: TargetResult,
    mode: str = AUTO,
    verbose: bool = False,
    log: Callable[[str], None] | None = None,
) -> str:
    """Determine whether *session* speaks the legacy or stateless protocol.

    Probes ``initialize`` (legacy handshake), then ``server/discover``, then a
    bare ``tools/list`` (both stateless). Returns the winning mode, or ``""``
    when the server answered none of them. Sets ``result.protocol_mode`` and
    ``session.protocol_mode`` as a side effect. A JSON-RPC error on every
    probe is recorded as an ``init`` finding so a sidecar rejection is not
    reported as silence.
    """
    _log = log or (lambda msg: None)
    handshake_errors: list[tuple[str, dict[str, Any]]] = []

    if mode in (AUTO, LEGACY):
        if verbose:
            _log("  [dim]Sending initialize...[/dim]")
        resp = session.call("initialize", MCP_INIT_PARAMS, retries=3)
        if resp and "result" in resp:
            result.server_info = _server_info(resp["result"])
            result.protocol_mode = LEGACY
            session.protocol_mode = LEGACY
            return LEGACY
        err = _jsonrpc_error(resp)
        if err is not None:
            handshake_errors.append(("initialize", err))
        if mode == LEGACY:
            _emit_handshake_failure(result, handshake_errors)
            return ""

    # Stateless: capabilities are optional, so a failed discover is not fatal.
    session.protocol_mode = STATELESS

    if verbose:
        _log("  [dim]Trying stateless server/discover...[/dim]")
    resp = session.call("server/discover", None, retries=2)
    if resp and "result" in resp:
        result.server_info = _server_info(resp["result"])
        result.protocol_mode = STATELESS
        if not result.scanned_anonymously():
            return STATELESS
        info = result.server_info.get("serverInfo", {})
        result.add(
            "auth",
            "HIGH",
            "Unauthenticated MCP server/discover accepted",
            f"Server '{info.get('name','?')}' v{info.get('version','?')} "
            f"disclosed capabilities to an anonymous caller via server/discover",
            evidence=json.dumps(resp["result"], indent=2)[:500],
            skip_transports=["stdio"],
            lane=5,
            transport="A",
        )
        return STATELESS
    err = _jsonrpc_error(resp)
    if err is not None:
        handshake_errors.append(("server/discover", err))

    if verbose:
        _log("  [dim]Trying stateless tools/list without discovery...[/dim]")
    resp = session.call("tools/list", None, retries=2)
    if resp and "result" in resp:
        result.protocol_mode = STATELESS
        return STATELESS
    err = _jsonrpc_error(resp)
    if err is not None:
        handshake_errors.append(("tools/list", err))

    session.protocol_mode = LEGACY
    _emit_handshake_failure(result, handshake_errors)
    return ""


def _emit_handshake_failure(
    result: TargetResult, errors: list[tuple[str, dict[str, Any]]],
) -> None:
    """Record a JSON-RPC handshake error. Silence is left to enumerate_server."""
    if not errors:
        return
    method, err = errors[0]
    label = _error_label(err)
    result.add(
        "init",
        "HIGH",
        f"MCP handshake rejected: {label}",
        f"{method} returned JSON-RPC error {label}. "
        "initialize, server/discover, and tools/list did not return a result.",
        evidence=json.dumps(err)[:500],
        lane=5,
        transport="A",
    )


def enumerate_server(
    session: MCPSessionProtocol,
    result: TargetResult,
    verbose: bool = False,
    log: Callable[[str], None] | None = None,
    max_pages: int = DEFAULT_MAX_PAGES,
    protocol_mode: str = AUTO,
) -> None:
    """Enumerate an MCP server: initialize, list tools/resources/prompts.

    When verbose=True and log is provided, emits detailed progress.
    """
    _log = log or (lambda msg: None)
    t0 = time.time()

    mode = negotiate_protocol(session, result, protocol_mode, verbose=verbose, log=log)

    if not mode:
        if isinstance(session, HTTPSession) and session.rate_limited:
            result.note_check_error("init", session.rate_limited)
        elif not any(f.check == "init" for f in result.findings):
            result.add(
                "init",
                "HIGH",
                "No response to MCP initialize",
                "Server did not respond to initialize, server/discover, or tools/list",
            )
        result.timings["enumerate"] = time.time() - t0
        return

    r = result.server_info
    info = r.get("serverInfo", {})
    caps = r.get("capabilities", {})

    if verbose:
        server_name = info.get("name", "?")
        server_version = info.get("version", "?")
        proto = r.get("protocolVersion", "?")
        server = escape(f"{server_name} v{server_version}  protocol={proto}")
        _log(f"  [dim]Server: {server} mode={mode}[/dim]")
        cap_list = list(caps.keys()) if caps else ["none"]
        _log(f"  [dim]Capabilities: {', '.join(cap_list)}[/dim]")

    if mode == LEGACY:
        # A successful handshake only proves the handshake works. It says
        # nothing about anonymous access when the scan supplied a credential,
        # so the finding is limited to scans that went in without one.
        if result.scanned_anonymously():
            result.add(
                "auth",
                "HIGH",
                "Unauthenticated MCP initialize accepted",
                f"Server '{info.get('name','?')}' v{info.get('version','?')} "
                f"accepted initialize with no credentials",
                evidence=json.dumps(r, indent=2)[:500],
                skip_transports=["stdio"],
                # The "anybody can initialize" failure is a Lane 5 (anonymous)
                # finding: it describes what a pre-auth caller can do.
                lane=5,
                transport="A",
            )

        # Part of the handshake, not of the finding: it must be sent whether or
        # not the scan was anonymous.
        session.notify("notifications/initialized")
        time.sleep(0.5)

    if verbose:
        _log("  [dim]Enumerating tools...[/dim]")

    for _attempt in range(3):
        tools, tools_truncated, tools_cache = _paginated_list(
            session, "tools/list", max_pages=max_pages, timeout=15,
        )
        if tools is not None:
            result.tools = tools
            result.list_cache["tools/list"] = tools_cache
            break
        time.sleep(1)

    if tools_truncated:
        result.add(
            "enumeration",
            "LOW",
            "Tool enumeration truncated at page cap",
            f"Server returned nextCursor beyond {max_pages}-page limit — "
            f"reported {len(result.tools)} tools but more may exist",
        )

    if verbose and result.tools:
        _log(f"  [dim]Tools ({len(result.tools)}):[/dim]")
        for t in result.tools:
            _log(f"  [dim]    {escape(t['name'])}: {escape(t.get('description', '')[:60])}[/dim]")

    if verbose:
        _log("  [dim]Enumerating resources...[/dim]")

    resources, res_truncated, res_cache = _paginated_list(
        session, "resources/list", max_pages=max_pages, timeout=15,
    )
    result.resources = resources
    result.list_cache["resources/list"] = res_cache

    if res_truncated:
        result.add(
            "enumeration",
            "LOW",
            "Resource enumeration truncated at page cap",
            f"Server returned nextCursor beyond {max_pages}-page limit — "
            f"reported {len(result.resources)} resources but more may exist",
        )

    if verbose and result.resources:
        _log(f"  [dim]Resources ({len(result.resources)}):[/dim]")
        for r_item in result.resources[:10]:
            _log(f"  [dim]    {escape(r_item.get('uri', r_item.get('name', '?')))}[/dim]")

    if verbose:
        _log("  [dim]Enumerating prompts...[/dim]")

    prompts, prompts_truncated, prompts_cache = _paginated_list(
        session, "prompts/list", max_pages=max_pages, timeout=15,
    )
    result.prompts = prompts
    result.list_cache["prompts/list"] = prompts_cache

    if prompts_truncated:
        result.add(
            "enumeration",
            "LOW",
            "Prompt enumeration truncated at page cap",
            f"Server returned nextCursor beyond {max_pages}-page limit — "
            f"reported {len(result.prompts)} prompts but more may exist",
        )

    if verbose and result.prompts:
        _log(f"  [dim]Prompts ({len(result.prompts)}):[/dim]")
        for p in result.prompts[:10]:
            _log(f"  [dim]    {p.get('name', '?')}[/dim]")

    if isinstance(session, HTTPSession) and session.rate_limited:
        result.note_check_error("enumerate", session.rate_limited)
    result.timings["enumerate"] = time.time() - t0
    if verbose:
        _log(f"  [dim]Enumeration done in {result.timings['enumerate']:.1f}s[/dim]")
