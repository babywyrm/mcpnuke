"""Plain HTTP POST transport and the header and SSE-body helpers every HTTP transport shares."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import socket
import time
from collections.abc import Callable
from typing import Any

import httpx

from mcpnuke.core.constants import build_jsonrpc_request as _jrpc
from mcpnuke.core.protocol import LEGACY, STATELESS, inject_meta, routing_headers


def _auth_headers(auth_token: str | None, extra_headers: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build headers with optional Authorization Bearer."""
    h = {"Accept": "text/event-stream"}
    if auth_token:
        h["Authorization"] = f"Bearer {auth_token}"
    if extra_headers:
        h.update(extra_headers)
    return h


# What a redirect to another host may keep. httpx drops only Authorization
# and Cookie there, so a --header API key, a session id, or a DPoP proof
# would otherwise follow the target's 307 to any host it names.
_CROSS_HOST_SAFE_HEADERS: frozenset[str] = frozenset(
    {"accept", "accept-encoding", "connection", "content-length", "content-type", "host", "user-agent"}
)


_METADATA_HOSTNAMES: frozenset[str] = frozenset({"metadata.google.internal"})


def _resolve(host: str) -> list[str]:
    """Every address *host* resolves to, or [] if it does not resolve."""
    try:
        return [str(info[4][0]) for info in socket.getaddrinfo(host, None)]
    except (OSError, UnicodeError):
        return []


def _is_link_local(address: str) -> bool | None:
    """Whether *address* is link-local, or None if it is not an IP literal."""
    try:
        ip = ipaddress.ip_address(address.strip("[]"))
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    return (mapped or ip).is_link_local


def is_metadata_host(host: str) -> bool:
    """True for a cloud instance metadata host: link-local or a known name.

    A name counts when any address it resolves to is link-local.

    ponytail: httpx resolves again when it connects, so a name that
    rebinds between the two lookups still passes. Pinning the checked
    address needs a custom transport.
    """
    if host.lower().rstrip(".") in _METADATA_HOSTNAMES:
        return True
    literal = _is_link_local(host)
    if literal is not None:
        return literal
    return any(_is_link_local(addr) for addr in _resolve(host))


def _same_host_hooks(home_url: str) -> dict[str, list[Callable[[httpx.Request], None]]]:
    """httpx event hooks for requests that leave *home_url*'s host.

    They strip credentials, and refuse a cloud metadata host outright.
    """
    home = httpx.URL(home_url).host

    def _strip(request: httpx.Request) -> None:
        if request.url.host != home:
            if is_metadata_host(request.url.host):
                raise httpx.RequestError(f"refusing metadata host {request.url.host}", request=request)
            for name in [n for n in request.headers if n.lower() not in _CROSS_HOST_SAFE_HEADERS]:
                del request.headers[name]

    return {"request": [_strip]}


def _mcp_headers(auth_token: str | None, extra_headers: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build MCP request headers with optional Authorization Bearer."""
    h = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if auth_token:
        h["Authorization"] = f"Bearer {auth_token}"
    if extra_headers:
        h.update(extra_headers)
    return h


def merge_headers(base: dict[str, Any], extra: dict[str, Any] | None) -> dict[str, Any]:
    """*base* updated with *extra*. A None value in *extra* removes that header."""
    merged = {**base, **(extra or {})}
    return {k: v for k, v in merged.items() if v is not None}


def _parse_sse_json(text: str, req_id: int | None = None) -> dict[str, Any] | None:
    """Extract JSON-RPC response from SSE body (event: message / data: {...})."""
    for line in text.splitlines():
        if line.startswith("data:"):
            data = line[5:].strip()
            if data:
                try:
                    msg = json.loads(data)
                    if isinstance(msg, dict) and (
                        req_id is None or msg.get("id") == req_id
                    ):
                        return msg
                except json.JSONDecodeError:
                    pass
    return None


class HTTPSession:
    """Plain HTTP POST fallback (no SSE). Handles both application/json and text/event-stream responses."""

    def __init__(
        self,
        base: str,
        post_url: str,
        timeout: float = 25.0,
        headers: dict[str, Any] | None = None,
        verify_tls: bool = False,
        protocol_mode: str = LEGACY,
    ):
        self.base = base
        self.sse_url = ""
        self.post_url = post_url
        self.timeout = timeout
        self.protocol_mode = protocol_mode
        self._req_id = 0
        self._session_id: str | None = None
        # The first 429 a call() met. Enumeration under one is incomplete.
        self.rate_limited: Exception | None = None
        self._headers = headers or {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        self._client = httpx.Client(
            verify=verify_tls, timeout=timeout, follow_redirects=True,
            event_hooks=_same_host_hooks(post_url),
        )

    def wait_ready(self, timeout: float = 10.0) -> bool:
        return True

    def _request_headers(
        self,
        method: str = "",
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        h = dict(self._headers)
        if self.protocol_mode == STATELESS:
            h.update(routing_headers(method, params, self.protocol_mode))
            return h
        if self._session_id:
            h["Mcp-Session-Id"] = self._session_id
        return h

    def _capture_session_id(self, resp_headers: httpx.Headers) -> None:
        if self.protocol_mode == STATELESS:
            return
        for k, v in resp_headers.items():
            if k.lower() == "mcp-session-id" and v:
                self._session_id = v
                break

    def post_raw(
        self,
        payload: dict[str, Any],
        extra_headers: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        """POST *payload* to the MCP endpoint and return the raw httpx response.

        For checks that must set transport headers themselves or read the HTTP
        status directly — the DPoP proof probes, which need a request that is
        otherwise fully authorized so a 401 means "missing proof" rather than
        "missing token". Ordinary callers want call(), which owns request ids,
        retries, and response parsing.

        Defined only on HTTP transports, so ``hasattr(session, "post_raw")``
        is the capability test for "this transport has headers to probe".

        A None value in *extra_headers* removes that header, so a probe can
        send the request without the scan's credential.
        """
        headers = merge_headers(
            self._request_headers(payload.get("method", ""), payload.get("params")),
            extra_headers,
        )
        return self._client.post(
            self.post_url,
            json=payload,
            headers=headers,
            timeout=timeout or self.timeout,
        )

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
        retries: int = 2,
    ) -> dict[str, Any] | None:
        for attempt in range(retries + 1):
            self._req_id += 1
            sent_params = (
                inject_meta(params, self.protocol_mode)
                if params or self.protocol_mode == STATELESS
                else params
            )
            try:
                r = self._client.post(
                    self.post_url,
                    json=_jrpc(method, sent_params, self._req_id),
                    headers=self._request_headers(method, params),
                    timeout=timeout or self.timeout,
                )
                self._capture_session_id(r.headers)
                if r.status_code == 429:
                    # Retrying only deepens the limit.
                    self.rate_limited = self.rate_limited or ConnectionError(
                        f"server rate-limited the scan: HTTP 429 on {method}"
                    )
                    return None
                if r.status_code in (200, 202):
                    ct = r.headers.get("content-type", "")
                    if "application/json" in ct:
                        body = r.json()
                        if isinstance(body, dict):
                            return body
                    if "text/event-stream" in ct or "jsonrpc" in r.text:
                        parsed = _parse_sse_json(r.text, self._req_id)
                        if parsed:
                            return parsed
                        try:
                            body = r.json()
                            if isinstance(body, dict):
                                return body
                        except Exception:
                            pass
            except Exception:
                if attempt < retries:
                    time.sleep(0.5)
        return None

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        sent_params = (
            inject_meta(params, self.protocol_mode)
            if params or self.protocol_mode == STATELESS
            else (params or {})
        )
        with contextlib.suppress(Exception):
            self._client.post(
                self.post_url,
                json={
                    "jsonrpc": "2.0",
                    "method": method,
                    "params": sent_params,
                },
                headers=self._request_headers(method, params),
                timeout=5,
            )

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._client.close()
