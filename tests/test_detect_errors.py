"""A failed transport detection says why, instead of only that it failed."""

import json
import socket
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from mcpnuke.core.session import HTTPSession, _detect_tool_server, detect_transport
from mcpnuke.scanner import scan_target


@pytest.fixture
def closed_url() -> str:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return f"http://127.0.0.1:{port}/mcp"


def test_detection_records_why_each_probe_failed(closed_url: str) -> None:
    errors: list[str] = []
    assert detect_transport(closed_url, connect_timeout=2, errors=errors) is None
    assert any("ConnectError" in e for e in errors), errors
    assert len(errors) == len(set(errors))


def test_errors_are_optional(closed_url: str) -> None:
    assert detect_transport(closed_url, connect_timeout=2) is None


def test_no_endpoint_finding_names_the_error(closed_url: str) -> None:
    result = scan_target(closed_url, [], timeout=2)
    (finding,) = [f for f in result.findings if f.check == "transport"]
    assert "ConnectError" in finding.detail


class _RateLimitedMCP(BaseHTTPRequestHandler):
    """A FastAPI-style JSON-RPC endpoint at /mcp whose limiter is tripped."""

    def log_message(self, *args: object) -> None:
        pass

    def _send(self, status: int, body: dict[str, object]) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        self._send(405 if self.path == "/mcp" else 404, {"detail": "no"})

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path != "/mcp":
            self._send(404, {"detail": "Not Found"})
        elif "method" in body:
            self._send(429, {"jsonrpc": "2.0", "id": body.get("id"),
                             "error": {"code": -32000, "message": "Rate limit exceeded"}})
        else:
            self._send(422, {"detail": [{"type": "missing", "loc": ["body", "method"],
                                         "msg": "Field required", "input": body}]})


@pytest.fixture
def rate_limited_url() -> Iterator[str]:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _RateLimitedMCP)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def test_rate_limited_mcp_endpoint_is_still_mcp(rate_limited_url: str) -> None:
    session = detect_transport(rate_limited_url + "/mcp", connect_timeout=2)
    assert isinstance(session, HTTPSession)
    session.close()


def test_json_rpc_validation_error_is_not_a_tool_server(rate_limited_url: str) -> None:
    """A tool server here enumerates every guessed name as a real tool."""
    assert _detect_tool_server(rate_limited_url, "/mcp", 2, None, False, None) is None
