"""SEP-2663 Tasks extension: task handles and their authorization.

A server that negotiates ``io.modelcontextprotocol/tasks`` may answer
``tools/call`` with a task and serve the outcome through ``tasks/get``,
``tasks/update``, and ``tasks/cancel``. SEP-2663 requires task IDs to be
unguessable, because they may act as bearer handles, and every task
request to be authorized. It removes ``tasks/list`` and forbids a task in
reply to a client that did not declare the extension.

Calls at most one tool, one the --safe-mode classifier passes, three
times. Every task probed is the scanner's own, and each is cancelled with
the scan's credential before the check returns.
"""

from __future__ import annotations

import os
import re
from typing import Any

import httpx

from mcpnuke.checks.base import time_check
from mcpnuke.checks.routing_header_binding import _rpc_succeeded
from mcpnuke.checks.tool_probes import _build_safe_args, _is_dangerous_tool
from mcpnuke.core.models import ProbeOpts, TargetResult
from mcpnuke.core.protocol import STATELESS, inject_meta
from mcpnuke.core.transports.base import HTTPCapableSession, MCPSessionProtocol

TASKS_EXTENSION: str = "io.modelcontextprotocol/tasks"
_CLIENT_CAPS_KEY: str = "io.modelcontextprotocol/clientCapabilities"
_ANON_METHODS: tuple[str, ...] = ("tasks/get", "tasks/update", "tasks/cancel")
_EVIDENCE_ID_CHARS: int = 64
_MIN_ID_LENGTH: int = 16
_UUID_V1: re.Pattern[str] = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-", re.IGNORECASE)
# Epoch seconds or milliseconds, 2017 to 2033, standing alone between
# delimiters. Bounded only by non-digits, it matched 116 in 300,000 random
# UUIDv4s, where a digit run sits between hex letters.
_EPOCH: re.Pattern[str] = re.compile(r"(?<![0-9A-Za-z])1[5-9]\d{8}(?:\d{3})?(?![0-9A-Za-z])")


def _guessable_reason(ids: list[str]) -> str:
    """Why these task IDs are guessable, or "" when nothing marks them."""
    for tid in ids:
        if tid.isdigit():
            return f"task ID {tid!r} is all digits"
        if len(tid) < _MIN_ID_LENGTH:
            return f"task ID {tid!r} is shorter than {_MIN_ID_LENGTH} characters"
        if _UUID_V1.match(tid):
            return f"task ID {tid!r} is a time-based UUIDv1"
        if _EPOCH.search(tid):
            return f"task ID {tid!r} embeds a Unix timestamp"
    if len(ids) >= 2:
        first, second = ids[0], ids[1]
        n = len(os.path.commonprefix([first, second]))
        if first[n:].isdigit() and second[n:].isdigit():
            return f"task IDs {first!r} and {second!r} differ only in a trailing number"
    return ""


def _advertised(result: TargetResult) -> bool:
    caps = result.server_info.get("capabilities")
    extensions = caps.get("extensions") if isinstance(caps, dict) else None
    return isinstance(extensions, dict) and TASKS_EXTENSION in extensions


def _call_params(tool: dict[str, Any], declare: bool) -> dict[str, Any]:
    params: dict[str, Any] = {"name": tool["name"], "arguments": _build_safe_args(tool)}
    if declare:
        params["_meta"] = {_CLIENT_CAPS_KEY: {"extensions": {TASKS_EXTENSION: {}}}}
    return params


def _task_id(resp: dict[str, Any] | None) -> str:
    res = resp.get("result") if isinstance(resp, dict) else None
    if not isinstance(res, dict) or res.get("resultType") != "task":
        return ""
    tid = res.get("taskId")
    return tid if isinstance(tid, str) else ""


def _anonymous_successes(session: MCPSessionProtocol, result: TargetResult, task_id: str) -> list[str]:
    """Task methods that answered *task_id* with the Authorization header removed."""
    if not isinstance(session, HTTPCapableSession) or result.scanned_anonymously():
        return []
    hits: list[str] = []
    for req_id, method in enumerate(_ANON_METHODS, start=1):
        params: dict[str, Any] = {"taskId": task_id}
        if method == "tasks/update":
            params["inputResponses"] = {}
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": inject_meta(params, STATELESS)}
        try:
            resp = session.post_raw(payload, extra_headers={"Authorization": None}, timeout=10)
        except httpx.HTTPError as exc:
            result.note_error(f"tasks_extension probe error: {exc}")
            break
        if _rpc_succeeded(resp):
            hits.append(method)
    return hits


def _short(ids: list[str]) -> str:
    return ", ".join(tid[:_EVIDENCE_ID_CHARS] for tid in ids)


def check_tasks_extension(
    session: MCPSessionProtocol,
    result: TargetResult,
    probe_opts: ProbeOpts | None = None,
) -> None:
    with time_check("tasks_extension", result):
        if (probe_opts or {}).get("no_invoke") or result.protocol_mode != STATELESS:
            return
        tool = next((t for t in result.tools if not _is_dangerous_tool(t)), None)
        if tool is None:
            return
        created: list[str] = []
        try:
            _probe(session, result, tool, created)
        finally:
            for tid in created:
                session.call("tasks/cancel", {"taskId": tid}, retries=0)


def _probe(session: MCPSessionProtocol, result: TargetResult, tool: dict[str, Any], created: list[str]) -> None:
    name = str(tool["name"])
    unsolicited = _task_id(session.call("tools/call", _call_params(tool, declare=False), retries=0))
    if unsolicited:
        created.append(unsolicited)
        result.add(
            "tasks_extension",
            "MEDIUM",
            "Server returned a task to a client that did not declare the Tasks extension",
            "SEP-2663 forbids CreateTaskResult unless the request declares "
            "io.modelcontextprotocol/tasks. A client that does not speak Tasks "
            "gets a handle instead of the tool result it asked for.",
            evidence=f"tool={name} task_id={_short([unsolicited])}",
        )
    if not _advertised(result):
        return

    declared = _call_params(tool, declare=True)
    ids = [tid for tid in (_task_id(session.call("tools/call", declared, retries=0)) for _ in range(2)) if tid]
    created.extend(ids)

    reason = _guessable_reason(ids)
    if reason:
        result.add(
            "tasks_extension",
            "HIGH",
            "Task IDs are guessable",
            "SEP-2663 requires unguessable task IDs because they may act as "
            f"bearer handles to another caller's results. Here {reason}.",
            evidence=f"tool={name} task_ids={_short(ids)}",
            taxonomy_id="MCP-T11",
        )

    anonymous = _anonymous_successes(session, result, ids[0]) if ids else []
    if anonymous:
        result.add(
            "tasks_extension",
            "CRITICAL",
            "Task requests succeed without credentials",
            "SEP-2663 requires an authorization check on every task request. "
            "With the scan's Authorization header removed, the server still "
            "answered for a task the scan created.",
            evidence=f"methods={', '.join(anonymous)} task_id={_short(ids[:1])}",
            taxonomy_id="MCP-T11",
        )

    listed = session.call("tasks/list", {}, retries=0)
    if isinstance(listed, dict) and "result" in listed:
        result.add(
            "tasks_extension",
            "MEDIUM",
            "Server still answers the removed tasks/list",
            "SEP-2663 removed tasks/list because it cannot be scoped to one "
            "caller. A server that answers it can hand one caller's task "
            "handles to another.",
            evidence="tasks/list returned a result",
        )
