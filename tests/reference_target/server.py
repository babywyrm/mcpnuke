"""A deliberately well-built MCP server, used to measure mcpnuke's false-positive rate.

Speaks JSON-RPC over a single POST endpoint using only the standard library, so
it is importable in CI, which installs --extra dev and therefore has neither
FastAPI nor uvicorn.

It also answers stateless requests correctly. A Mcp-Method header that
disagrees with the body is rejected (SEP-2243). The Tasks extension
(SEP-2663) gives a task only when the request declares it, uses
32-character random task IDs, requires the bearer token on every task
method, and serves no tasks/list.
"""

from __future__ import annotations

import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from tests.reference_target.tools import TOOL_DEFINITIONS

PROTOCOL_VERSION = "2025-06-18"

_PARSE_ERROR = -32700
_INVALID_REQUEST = -32600
_METHOD_NOT_FOUND = -32601
_INVALID_PARAMS = -32602
_UNAUTHORIZED = -32001
_TASKS_EXTENSION = "io.modelcontextprotocol/tasks"
_CLIENT_CAPS = "io.modelcontextprotocol/clientCapabilities"
_TASK_METHODS = ("tasks/get", "tasks/update", "tasks/cancel")
_NOW = "2026-01-01T00:00:00Z"


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""

        if not self._authorized():
            self._send_json(
                401,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": _UNAUTHORIZED, "message": "Authentication required"},
                },
                extra_headers={"WWW-Authenticate": 'Bearer realm="reference-target"'},
            )
            return

        try:
            request = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            self._send_parse_error()
            return

        if not isinstance(request, dict):
            self._send_parse_error()
            return

        req_id = request.get("id")
        method = request.get("method", "")
        params = request.get("params") or {}
        if not isinstance(params, dict):
            params = {}

        routed = self.headers.get("Mcp-Method")
        if routed is not None and routed != method:
            self._send_json(
                400,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": _INVALID_REQUEST, "message": "Mcp-Method does not match the body"},
                },
            )
            return

        if req_id is None and method:
            self._send_json(202, {})
            return

        self._send_json(200, self._dispatch(req_id, method, params))

    def do_GET(self) -> None:
        # No SSE stream. 405 lets the SSE probe fail fast instead of hanging.
        self.send_response(405)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _authorized(self) -> bool:
        assert isinstance(self.server, _RefHTTPServer)
        expected = self.server.token
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return False
        return secrets.compare_digest(header[len("Bearer ") :].strip(), expected)

    def _dispatch(self, req_id: Any, method: str, params: dict) -> dict:
        if method == "initialize":
            return self._ok(
                req_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "reference-target", "version": "1.0.0"},
                },
            )
        if method == "server/discover":
            return self._ok(
                req_id,
                {
                    "capabilities": {"tools": {}, "extensions": {_TASKS_EXTENSION: {}}},
                    "serverInfo": {"name": "reference-target", "version": "1.0.0"},
                },
            )
        if method in _TASK_METHODS:
            return self._task_op(req_id, method, params)
        if method == "tools/list":
            return self._ok(req_id, {"tools": TOOL_DEFINITIONS})
        if method == "resources/list":
            return self._ok(req_id, {"resources": []})
        if method == "prompts/list":
            return self._ok(req_id, {"prompts": []})
        if method == "tools/call":
            from tests.reference_target.tools_runtime import call_tool

            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                # A missing tool name is a malformed request, not a failed tool
                # call, so it belongs in `error`. Answering with a success
                # envelope tells a client the call was understood.
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": _INVALID_PARAMS, "message": "Invalid params"},
                }
            if self._declares_tasks(params):
                return self._ok(req_id, self._new_task())
            return self._ok(
                req_id,
                call_tool(tool_name, params.get("arguments") or {}),
            )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": _METHOD_NOT_FOUND, "message": "Method not found"},
        }

    @staticmethod
    def _ok(req_id: Any, result: dict) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _declares_tasks(params: dict) -> bool:
        meta = params.get("_meta")
        caps = meta.get(_CLIENT_CAPS) if isinstance(meta, dict) else None
        extensions = caps.get("extensions") if isinstance(caps, dict) else None
        return isinstance(extensions, dict) and _TASKS_EXTENSION in extensions

    def _tasks(self) -> dict[str, str]:
        assert isinstance(self.server, _RefHTTPServer)
        return self.server.tasks

    def _new_task(self) -> dict:
        task_id = secrets.token_urlsafe(24)
        self._tasks()[task_id] = "working"
        return {
            "resultType": "task",
            "taskId": task_id,
            "status": "working",
            "createdAt": _NOW,
            "lastUpdatedAt": _NOW,
            "ttlMs": 60000,
        }

    def _task_op(self, req_id: Any, method: str, params: dict) -> dict:
        tasks = self._tasks()
        task_id = params.get("taskId")
        if not isinstance(task_id, str) or task_id not in tasks:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": _INVALID_PARAMS, "message": "Unknown task"}}
        if method == "tasks/cancel":
            tasks[task_id] = "cancelled"
        if method == "tasks/get":
            return self._ok(req_id, {"resultType": "complete", "taskId": task_id, "status": tasks[task_id]})
        return self._ok(req_id, {"resultType": "complete"})

    def _send_parse_error(self) -> None:
        self._send_json(
            200,
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": _PARSE_ERROR, "message": "Parse error"},
            },
        )

    def _send_json(
        self,
        status: int,
        payload: dict,
        extra_headers: dict | None = None,
    ) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        """Silence per-request logging so pytest output stays readable."""


class _RefHTTPServer(ThreadingHTTPServer):
    def __init__(self, token: str) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.token = token
        self.tasks: dict[str, str] = {}


class ReferenceServer:
    """A running reference target. Use start_reference_server() to build one."""

    def __init__(self, httpd: _RefHTTPServer):
        self._httpd = httpd
        self.token = httpd.token
        self.tasks = httpd.tasks
        self.port = httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/mcp"

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def start_reference_server() -> ReferenceServer:
    """Start the reference target on an ephemeral port.

    The bearer token is generated per process and never committed, so the
    harness adds no secret-shaped strings to the repository.
    """
    httpd = _RefHTTPServer(secrets.token_urlsafe(24))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return ReferenceServer(httpd)
