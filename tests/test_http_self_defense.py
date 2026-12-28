"""Scanner HTTP self-defense tests: decompression bombs and DNS rebinding.

Guards against hostile MCP targets:
1. Unbounded gzip/deflate/nested decompression bombs (CVE-2026-142228).
2. Oversized uncompressed responses (with or without Content-Length).
3. DNS rebinding between metadata-host validation and TCP connect.
"""

from __future__ import annotations

import gzip
import zlib

import httpcore
import httpx
import pytest

from mcpnuke.core.transports import http as http_transport
from mcpnuke.core.transports.http import (
    HTTPSession,
    _MetadataSafeBackend,
    build_http_client,
)


def _streaming_client(
    handler: httpx.MockTransport,
    *,
    max_response_bytes: int = 16_384,
    home_url: str | None = "http://mcp.lab",
) -> httpx.Client:
    hooks = http_transport._client_event_hooks(
        home_url=home_url,
        max_response_bytes=max_response_bytes,
    )
    return httpx.Client(transport=handler, follow_redirects=True, event_hooks=hooks)


# --- Bounded decompression (CVE-2026-142228 mitigation) ---


def test_gzip_bomb_is_rejected_without_full_expansion() -> None:
    bomb = gzip.compress(b"A" * 512_000)
    assert len(bomb) < 2_048

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            stream=httpx.ByteStream(bomb),
            headers={"content-encoding": "gzip", "content-type": "application/json"},
        )

    with (
        _streaming_client(httpx.MockTransport(handler), max_response_bytes=16_384) as client,
        pytest.raises(httpx.DecodingError),
    ):
        client.get("http://mcp.lab/mcp")


def test_deflate_bomb_is_rejected() -> None:
    bomb = zlib.compress(b"B" * 512_000)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            stream=httpx.ByteStream(bomb),
            headers={"content-encoding": "deflate"},
        )

    with (
        _streaming_client(httpx.MockTransport(handler), max_response_bytes=16_384) as client,
        pytest.raises(httpx.DecodingError),
    ):
        client.get("http://mcp.lab/mcp")


def test_raw_deflate_bomb_is_rejected() -> None:
    compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    bomb = compressor.compress(b"C" * 512_000) + compressor.flush()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            stream=httpx.ByteStream(bomb),
            headers={"content-encoding": "deflate"},
        )

    with (
        _streaming_client(httpx.MockTransport(handler), max_response_bytes=16_384) as client,
        pytest.raises(httpx.DecodingError),
    ):
        client.get("http://mcp.lab/mcp")


def test_nested_gzip_bomb_is_rejected() -> None:
    bomb = gzip.compress(gzip.compress(b"D" * 512_000))

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            stream=httpx.ByteStream(bomb),
            headers={"content-encoding": "gzip, gzip"},
        )

    with (
        _streaming_client(httpx.MockTransport(handler), max_response_bytes=16_384) as client,
        pytest.raises(httpx.DecodingError),
    ):
        client.get("http://mcp.lab/mcp")


def test_excessive_chained_encodings_rejected() -> None:
    payload = gzip.compress(gzip.compress(gzip.compress(b"ok")))

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            stream=httpx.ByteStream(payload),
            headers={"content-encoding": "gzip, gzip, gzip"},
        )

    with (
        _streaming_client(httpx.MockTransport(handler), max_response_bytes=16_384) as client,
        pytest.raises(httpx.DecodingError),
    ):
        client.get("http://mcp.lab/mcp")


def test_oversized_content_length_rejected_before_body_read() -> None:
    read_called = False

    class _FailIfRead(httpx.SyncByteStream):
        def __iter__(self):
            nonlocal read_called
            read_called = True
            yield b"x" * 100

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            stream=_FailIfRead(),
            headers={"content-length": "99999999"},
        )

    with (
        _streaming_client(httpx.MockTransport(handler), max_response_bytes=16_384) as client,
        pytest.raises(httpx.DecodingError),
    ):
        client.get("http://mcp.lab/mcp")
    assert not read_called


def test_oversized_uncompressed_chunked_body_is_rejected() -> None:
    class _Chunked(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(10):
                yield b"X" * 4_096

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_Chunked())

    with (
        _streaming_client(httpx.MockTransport(handler), max_response_bytes=16_384) as client,
        pytest.raises(httpx.DecodingError),
    ):
        client.get("http://mcp.lab/mcp")


def test_valid_gzip_and_deflate_under_limit_decode_normally() -> None:
    expected = b'{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}'

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/gz":
            return httpx.Response(
                200,
                stream=httpx.ByteStream(gzip.compress(expected)),
                headers={"content-encoding": "gzip", "content-type": "application/json"},
            )
        return httpx.Response(
            200,
            stream=httpx.ByteStream(zlib.compress(expected)),
            headers={"content-encoding": "deflate", "content-type": "application/json"},
        )

    with _streaming_client(httpx.MockTransport(handler), max_response_bytes=16_384) as client:
        assert client.get("http://mcp.lab/gz").content == expected
        assert client.get("http://mcp.lab/df").content == expected


def test_uncompressed_sse_stream_is_not_capped_by_body_limit() -> None:
    lines = [f"data: {i:04d} {'x' * 50}\n\n".encode() for i in range(20)]

    class _SSE(httpx.SyncByteStream):
        def __iter__(self):
            yield from lines

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            stream=_SSE(),
            headers={"content-type": "text/event-stream"},
        )

    with (
        _streaming_client(httpx.MockTransport(handler), max_response_bytes=256) as client,
        client.stream("GET", "http://mcp.lab/sse") as resp,
    ):
        received = [ln for ln in resp.iter_lines() if ln.startswith("data:")]
    assert len(received) == 20


def test_compressed_sse_bomb_is_still_rejected() -> None:
    bomb = gzip.compress(b"data: " + b"A" * 512_000 + b"\n\n")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            stream=httpx.ByteStream(bomb),
            headers={"content-type": "text/event-stream", "content-encoding": "gzip"},
        )

    with (
        _streaming_client(httpx.MockTransport(handler), max_response_bytes=16_384) as client,
        pytest.raises(httpx.DecodingError),
        client.stream("GET", "http://mcp.lab/sse") as resp,
    ):
        for _ in resp.iter_lines():
            pass


def test_http_session_survives_gzip_bomb(monkeypatch: pytest.MonkeyPatch) -> None:
    bomb = gzip.compress(b"Z" * 512_000)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            stream=httpx.ByteStream(bomb),
            headers={"content-encoding": "gzip", "content-type": "application/json"},
        )

    real = httpx.Client
    monkeypatch.setattr(http_transport, "MAX_RESPONSE_BYTES", 16_384)
    monkeypatch.setattr(
        httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw)
    )
    session = HTTPSession("http://mcp.lab", "http://mcp.lab/mcp")
    try:
        assert session.call("tools/list", retries=0) is None
    finally:
        session.close()


# --- DNS-pinned metadata guard (_MetadataSafeBackend) ---


def test_metadata_safe_backend_pins_resolved_ip_against_dns_rebinding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lookups = 0
    answers = [["10.0.0.5"], ["169.254.169.254"]]

    def rebinding_resolve(host: str) -> list[str]:
        nonlocal lookups
        idx = min(lookups, len(answers) - 1)
        lookups += 1
        return answers[idx]

    connected: list[tuple[str, int]] = []
    sentinel = object()

    def fake_connect_tcp(
        self: httpcore.SyncBackend,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ) -> object:
        connected.append((host, port))
        return sentinel

    monkeypatch.setattr(http_transport, "_resolve", rebinding_resolve)
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", fake_connect_tcp)

    backend = _MetadataSafeBackend(home_host="mcp.lab")
    stream = backend.connect_tcp("rebind.attacker.lab", 443)
    assert stream is sentinel
    assert lookups == 1
    assert connected == [("10.0.0.5", 443)]


def test_metadata_safe_backend_refuses_metadata_name_and_link_local(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connected: list[tuple[str, int]] = []

    def fake_connect_tcp(
        self: httpcore.SyncBackend,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ) -> object:
        connected.append((host, port))
        return object()

    monkeypatch.setattr(
        http_transport,
        "_resolve",
        lambda host: ["10.0.0.9", "169.254.169.254"] if host == "mixed.lab" else [],
    )
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", fake_connect_tcp)

    backend = _MetadataSafeBackend(home_host="mcp.lab")
    for bad in ("169.254.169.254", "fe80::1", "metadata.google.internal", "mixed.lab"):
        with pytest.raises(httpcore.ConnectError, match="metadata"):
            backend.connect_tcp(bad, 80)
    assert connected == []


def test_metadata_safe_backend_falls_back_across_checked_ips_without_re_resolving(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lookups = 0

    def resolve_dual(host: str) -> list[str]:
        nonlocal lookups
        lookups += 1
        return ["10.0.0.9", "10.0.0.5"]

    attempted: list[str] = []
    sentinel = object()

    def fake_connect_tcp(
        self: httpcore.SyncBackend,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ) -> object:
        attempted.append(host)
        if host == "10.0.0.9":
            raise httpcore.ConnectError("unreachable")
        return sentinel

    monkeypatch.setattr(http_transport, "_resolve", resolve_dual)
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", fake_connect_tcp)

    backend = _MetadataSafeBackend(home_host="mcp.lab")
    assert backend.connect_tcp("dual.lab", 443) is sentinel
    assert lookups == 1
    assert attempted == ["10.0.0.9", "10.0.0.5"]


def test_build_http_client_wires_safe_transport_by_default() -> None:
    client = build_http_client(verify_tls=False, timeout=5.0, home_url="http://mcp.lab")
    try:
        assert isinstance(client._transport, http_transport._SafeHTTPTransport)
    finally:
        client.close()
