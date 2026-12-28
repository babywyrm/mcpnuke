"""Plain HTTP POST transport and the header and SSE-body helpers every HTTP transport shares."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import socket
import time
import zlib
from collections.abc import Callable, Iterable
from typing import Any

import httpcore
import httpx
from httpx._decoders import ContentDecoder

from mcpnuke.core.constants import build_jsonrpc_request as _jrpc
from mcpnuke.core.protocol import LEGACY, STATELESS, inject_meta, routing_headers

# Cap decompressed HTTP response bodies so a hostile target cannot OOM the
# scanner with a gzip/deflate bomb (mitigates CVE-2026-142228 regardless of
# httpx's upstream decoder) or an unbounded chunked body.
MAX_RESPONSE_BYTES: int = 16 * 1024 * 1024
_MAX_CONTENT_ENCODINGS: int = 2
_REAL_HTTPX_CLIENT: type[httpx.Client] = httpx.Client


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

    A name counts when any address it resolves to is link-local. On real HTTP
    clients built through :func:`build_http_client`, ``_MetadataSafeBackend``
    also enforces this check at TCP connect time and dials the checked IP
    directly so DNS rebinding between lookup and connect cannot bypass it.
    """
    if host.lower().rstrip(".") in _METADATA_HOSTNAMES:
        return True
    literal = _is_link_local(host)
    if literal is not None:
        return literal
    return any(_is_link_local(addr) for addr in _resolve(host))


class _BoundedIdentityDecoder(ContentDecoder):
    """Identity decoder that aborts once the response body exceeds *max_bytes*."""

    def __init__(self, max_bytes: int) -> None:
        self._max_bytes = max_bytes
        self._emitted = 0

    def decode(self, data: bytes) -> bytes:
        self._emitted += len(data)
        if self._emitted > self._max_bytes:
            raise httpx.DecodingError(
                f"response exceeds {self._max_bytes} byte limit"
            )
        return data

    def flush(self) -> bytes:
        return b""


class _BoundedZlibDecoder(ContentDecoder):
    """Gzip/deflate decoder that bounds decompressed output inside zlib."""

    def __init__(self, mode: str, max_bytes: int) -> None:
        self._mode = mode
        self._max_bytes = max_bytes
        self._emitted = 0
        self._first_attempt = True
        self._decompressor = (
            zlib.decompressobj(zlib.MAX_WBITS | 16)
            if mode == "gzip"
            else zlib.decompressobj()
        )

    def decode(self, data: bytes) -> bytes:
        remaining = self._max_bytes - self._emitted
        if remaining < 0:
            raise httpx.DecodingError(
                f"response exceeds {self._max_bytes} byte limit"
            )
        was_first = self._first_attempt
        self._first_attempt = False
        try:
            out = self._decompressor.decompress(data, remaining + 1)
        except zlib.error as exc:
            if self._mode == "deflate" and was_first:
                self._decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                try:
                    out = self._decompressor.decompress(data, remaining + 1)
                except zlib.error as raw_exc:
                    raise httpx.DecodingError(str(raw_exc)) from raw_exc
            else:
                raise httpx.DecodingError(str(exc)) from exc
        self._emitted += len(out)
        if self._emitted > self._max_bytes or self._decompressor.unconsumed_tail:
            raise httpx.DecodingError(
                f"response exceeds {self._max_bytes} byte limit"
            )
        return out

    def flush(self) -> bytes:
        try:
            out = self._decompressor.flush()
        except zlib.error as exc:
            raise httpx.DecodingError(str(exc)) from exc
        self._emitted += len(out)
        if self._emitted > self._max_bytes:
            raise httpx.DecodingError(
                f"response exceeds {self._max_bytes} byte limit"
            )
        return out


class _BoundedMultiDecoder(ContentDecoder):
    """Apply chained bounded decoders in reverse Content-Encoding order."""

    def __init__(self, children: list[ContentDecoder]) -> None:
        self._children = list(reversed(children))

    def decode(self, data: bytes) -> bytes:
        out = data
        for child in self._children:
            out = child.decode(out)
        return out

    def flush(self) -> bytes:
        out = b""
        for child in self._children:
            out = child.decode(out) + child.flush()
        return out


def _build_bounded_decoder(
    encodings: list[str], max_bytes: int
) -> ContentDecoder:
    if len(encodings) > _MAX_CONTENT_ENCODINGS:
        raise httpx.DecodingError(
            f"too many content encodings ({len(encodings)} > {_MAX_CONTENT_ENCODINGS})"
        )
    if not encodings:
        return _BoundedIdentityDecoder(max_bytes)
    decoders: list[ContentDecoder] = []
    for enc in encodings:
        if enc in ("gzip", "deflate"):
            decoders.append(_BoundedZlibDecoder(enc, max_bytes))
        else:
            raise httpx.DecodingError(f"unsupported content-encoding: {enc}")
    if len(decoders) == 1:
        return decoders[0]
    return _BoundedMultiDecoder(decoders)


def _bound_response(response: httpx.Response, max_bytes: int) -> None:
    """Install a size-bounded decoder before httpx reads the response body."""
    raw_len = response.headers.get("content-length")
    if raw_len is not None:
        try:
            if int(raw_len) > max_bytes:
                raise httpx.DecodingError(
                    f"response Content-Length {raw_len} exceeds {max_bytes} byte limit"
                )
        except ValueError:
            pass

    if hasattr(response, "_content"):
        if len(response._content) > max_bytes:
            raise httpx.DecodingError(
                f"response exceeds {max_bytes} byte limit"
            )
        return

    encodings = [
        value.strip().lower()
        for value in response.headers.get_list("content-encoding", split_commas=True)
        if value.strip() and value.strip().lower() != "identity"
    ]
    # Long-lived uncompressed SSE streams yield line-by-line without buffering
    # the whole body; compressed SSE streams still get bounded against bombs.
    if (
        not encodings
        and response.request.method == "GET"
        and "text/event-stream" in response.headers.get("content-type", "").lower()
    ):
        return

    response._decoder = _build_bounded_decoder(encodings, max_bytes)


def _client_event_hooks(
    *,
    home_url: str | None = None,
    max_response_bytes: int | None = None,
) -> dict[str, list[Callable[..., None]]]:
    """Request + response hooks guarding credentials, metadata hosts, and body size."""
    home = httpx.URL(home_url).host if home_url else None

    def _guard_request(request: httpx.Request) -> None:
        # Restrict advertised encodings to gzip/deflate so optional brotli/zstd
        # decoders cannot bypass our C-level zlib max_length cap.
        request.headers["Accept-Encoding"] = "gzip, deflate"
        if home is None:
            if is_metadata_host(request.url.host):
                raise httpx.RequestError(
                    f"refusing metadata host {request.url.host}", request=request
                )
            return
        if request.url.host != home:
            if is_metadata_host(request.url.host):
                raise httpx.RequestError(
                    f"refusing metadata host {request.url.host}", request=request
                )
            for name in [
                n for n in request.headers if n.lower() not in _CROSS_HOST_SAFE_HEADERS
            ]:
                del request.headers[name]

    def _guard_response(response: httpx.Response) -> None:
        limit = MAX_RESPONSE_BYTES if max_response_bytes is None else max_response_bytes
        _bound_response(response, limit)

    return {"request": [_guard_request], "response": [_guard_response]}


def _same_host_hooks(home_url: str) -> dict[str, list[Callable[..., None]]]:
    """httpx event hooks for requests that leave *home_url*'s host.

    They strip credentials, refuse a cloud metadata host outright, and cap
    decompressed response bodies.
    """
    return _client_event_hooks(home_url=home_url)


_SocketOption = (
    tuple[int, int, int]
    | tuple[int, int, bytes | bytearray]
    | tuple[int, int, None, int]
)


class _MetadataSafeBackend(httpcore.SyncBackend):
    """Resolve non-home hostnames once, refuse link-local IPs, and dial the checked IP."""

    def __init__(self, *, home_host: str = "") -> None:
        self._home_host = home_host.lower().rstrip(".")

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[_SocketOption] | None = None,
    ) -> httpcore.NetworkStream:
        normalized = host.lower().rstrip(".")
        if self._home_host and normalized == self._home_host:
            return super().connect_tcp(
                host,
                port,
                timeout=timeout,
                local_address=local_address,
                socket_options=socket_options,
            )

        if normalized in _METADATA_HOSTNAMES:
            raise httpcore.ConnectError(f"refusing metadata host {host}")

        literal = _is_link_local(host)
        if literal is not None:
            if literal:
                raise httpcore.ConnectError(f"refusing metadata host {host}")
            return super().connect_tcp(
                host,
                port,
                timeout=timeout,
                local_address=local_address,
                socket_options=socket_options,
            )

        addresses = _resolve(host)
        if not addresses:
            raise httpcore.ConnectError(f"failed to resolve {host}")
        if any(_is_link_local(addr) for addr in addresses):
            raise httpcore.ConnectError(f"refusing metadata host {host}")

        last_exc: httpcore.ConnectError | None = None
        for addr in addresses:
            try:
                return super().connect_tcp(
                    addr,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except httpcore.ConnectError as exc:
                last_exc = exc
        raise last_exc or httpcore.ConnectError(f"failed to connect to {host}")


class _SafeHTTPTransport(httpx.HTTPTransport):
    """HTTPTransport backed by ``_MetadataSafeBackend`` to eliminate DNS rebinding."""

    def __init__(
        self,
        *,
        verify: bool = False,
        home_host: str = "",
    ) -> None:
        ssl_context = httpx.create_ssl_context(verify=verify)
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context,
            network_backend=_MetadataSafeBackend(home_host=home_host),
        )


def build_http_client(
    *,
    verify_tls: bool = False,
    timeout: float | httpx.Timeout = 25.0,
    follow_redirects: bool = True,
    home_url: str | None = None,
    max_response_bytes: int | None = None,
) -> httpx.Client:
    """Build an httpx.Client with bounded decompression and DNS-pinned IMDS guards."""
    hooks = _client_event_hooks(
        home_url=home_url,
        max_response_bytes=max_response_bytes,
    )
    if httpx.Client is _REAL_HTTPX_CLIENT:
        home_host = httpx.URL(home_url).host if home_url else ""
        return httpx.Client(
            verify=verify_tls,
            timeout=timeout,
            follow_redirects=follow_redirects,
            event_hooks=hooks,
            transport=_SafeHTTPTransport(verify=verify_tls, home_host=home_host),
        )
    # Test suites monkeypatch httpx.Client to inject MockTransport; omit
    # transport= so their wrapper does not collide while keeping all hooks active.
    return httpx.Client(
        verify=verify_tls,
        timeout=timeout,
        follow_redirects=follow_redirects,
        event_hooks=hooks,
    )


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
        self._client = build_http_client(
            verify_tls=verify_tls,
            timeout=timeout,
            follow_redirects=True,
            home_url=post_url,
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
