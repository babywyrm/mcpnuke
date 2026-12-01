"""SEP-3415 Events extension: webhook subscriptions and anonymous polling.

A server that advertises ``io.modelcontextprotocol/events`` may deliver
events by POSTing to a URL the client supplies. SEP-3415 requires an
authenticated principal for a webhook subscription, an https callback, a
whsec_ secret of 24 to 64 bytes, validation of the callback address, and
a fixed data.reason on a callback error.

Callbacks point at mcpnuke-probe.invalid, which never resolves. The one
exception is the target's own loopback on a closed port, which
--safe-mode skips. Every subscription a probe creates is unsubscribed,
with the credential it was created with, before the check returns.
"""

from __future__ import annotations

import base64
import secrets
from dataclasses import dataclass
from typing import Any

import httpx

from mcpnuke.checks.base import time_check
from mcpnuke.checks.routing_header_binding import _rpc_body
from mcpnuke.checks.tool_probes import _build_safe_args
from mcpnuke.core.models import ProbeOpts, TargetResult
from mcpnuke.core.protocol import STATELESS, inject_meta
from mcpnuke.core.transports.base import HTTPCapableSession, MCPSessionProtocol

EVENTS_EXTENSION: str = "io.modelcontextprotocol/events"
_CLIENT_CAPS_KEY: str = "io.modelcontextprotocol/clientCapabilities"
_CALLBACK_ERROR: int = -32027
_CALLBACK_REASONS: frozenset[str] = frozenset(
    {"connection_refused", "timeout", "tls_error", "http_4xx", "http_5xx", "challenge_failed"}
)
_PROBE_HOST: str = "mcpnuke-probe.invalid"
# The target's own loopback, on a port where nothing listens.
_LOOPBACK_CALLBACK: str = "https://127.0.0.1:1/mcpnuke-probe"
_TTL_MS: int = 60000
_SSRF_TAXONOMY_ID: str = "MCP-T06"
_EVIDENCE_CHARS: int = 120


@dataclass(frozen=True)
class _Subscription:
    url: str
    anonymous: bool


def _secret() -> str:
    return "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode()


def _callback(scheme: str = "https") -> str:
    return f"{scheme}://{_PROBE_HOST}/{secrets.token_hex(8)}"


def _advertised(result: TargetResult) -> bool:
    caps = result.server_info.get("capabilities")
    extensions = caps.get("extensions") if isinstance(caps, dict) else None
    return isinstance(extensions, dict) and EVENTS_EXTENSION in extensions


def _declare(params: dict[str, Any]) -> dict[str, Any]:
    return {**params, "_meta": {_CLIENT_CAPS_KEY: {"extensions": {EVENTS_EXTENSION: {}}}}}


def _events(reply: dict[str, Any] | None) -> list[dict[str, Any]]:
    res = reply.get("result") if isinstance(reply, dict) else None
    events = res.get("events") if isinstance(res, dict) else None
    return [e for e in events if isinstance(e, dict)] if isinstance(events, list) else []


def _event_with(events: list[dict[str, Any]], mode: str) -> dict[str, Any] | None:
    for event in events:
        delivery = event.get("delivery")
        if isinstance(event.get("name"), str) and isinstance(delivery, list) and mode in delivery:
            return event
    return None


def _succeeded(reply: dict[str, Any] | None) -> bool:
    return isinstance(reply, dict) and "result" in reply and "error" not in reply


def _callback_error(reply: dict[str, Any] | None) -> dict[str, Any] | None:
    error = reply.get("error") if isinstance(reply, dict) else None
    return error if isinstance(error, dict) and error.get("code") == _CALLBACK_ERROR else None


def _accepted(reply: dict[str, Any] | None) -> bool:
    """A result, or a callback error showing validation passed and the endpoint was tried."""
    return _succeeded(reply) or _callback_error(reply) is not None


def _leaked_reason(reply: dict[str, Any] | None) -> str:
    error = _callback_error(reply)
    data = error.get("data") if error else None
    reason = data.get("reason") if isinstance(data, dict) else None
    if reason is None or reason in _CALLBACK_REASONS:
        return ""
    return str(reason)[:_EVIDENCE_CHARS]


def _send(
    session: MCPSessionProtocol,
    result: TargetResult,
    method: str,
    params: dict[str, Any],
    anonymous: bool,
) -> dict[str, Any] | None:
    """One events/* request; *anonymous* sends it without the scan's credential."""
    declared = _declare(params)
    if not anonymous or result.scanned_anonymously():
        return session.call(method, declared, retries=0)
    if not isinstance(session, HTTPCapableSession):
        return None
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": inject_meta(declared, STATELESS)}
    try:
        resp = session.post_raw(payload, extra_headers={"Authorization": None}, timeout=10)
    except httpx.HTTPError as exc:
        result.note_error(f"events_extension probe error: {exc}")
        return None
    return _rpc_body(resp) if resp.status_code in (200, 202) else None


def check_events_extension(
    session: MCPSessionProtocol,
    result: TargetResult,
    probe_opts: ProbeOpts | None = None,
) -> None:
    opts = probe_opts or {}
    with time_check("events_extension", result):
        if opts.get("no_invoke") or result.protocol_mode != STATELESS or not _advertised(result):
            return
        events = _events(session.call("events/list", _declare({}), retries=0))
        webhook = _event_with(events, "webhook")
        if webhook is not None:
            _probe_webhook(session, result, webhook, bool(opts.get("safe_mode")))
        poll = _event_with(events, "poll")
        if poll is not None and not result.scanned_anonymously():
            _probe_poll(session, result, poll)


def _probe_webhook(
    session: MCPSessionProtocol, result: TargetResult, event: dict[str, Any], safe_mode: bool
) -> None:
    name = str(event["name"])
    args = _build_safe_args(event)
    created: list[_Subscription] = []

    def subscribe(url: str, secret: str, anonymous: bool = False) -> dict[str, Any] | None:
        delivery = {"mode": "webhook", "url": url, "secret": secret}
        params = {"name": name, "arguments": args, "delivery": delivery, "ttlMs": _TTL_MS}
        reply = _send(session, result, "events/subscribe", params, anonymous)
        if _succeeded(reply):
            created.append(_Subscription(url, anonymous))
        return reply

    try:
        replies: list[dict[str, Any] | None] = []
        anon = subscribe(_callback(), _secret(), anonymous=True)
        replies.append(anon)
        if _accepted(anon):
            result.add(
                "events_extension",
                "CRITICAL",
                "Webhook subscription accepted without credentials",
                "SEP-3415 requires an authenticated principal for a webhook "
                "subscription. Without one the subscription tuple is guessable: "
                "any caller can unsubscribe another tenant or rotate its secret.",
                evidence=f"event={name}",
            )
        cleartext = subscribe(_callback("http"), _secret())
        replies.append(cleartext)
        if _accepted(cleartext):
            result.add(
                "events_extension",
                "MEDIUM",
                "Webhook accepts a cleartext callback",
                "SEP-3415 requires an https callback. Over http, the signed "
                "event payloads cross the network readable.",
                evidence=f"event={name} scheme=http",
            )
        weak = subscribe(_callback(), "mcpnuke")
        replies.append(weak)
        if _accepted(weak):
            result.add(
                "events_extension",
                "MEDIUM",
                "Webhook accepts a weak signing secret",
                "SEP-3415 requires a whsec_ secret of 24 to 64 random bytes. "
                "A short secret lets a third party forge deliveries.",
                evidence=f"event={name} secret=mcpnuke",
            )
        if not safe_mode:
            internal = subscribe(_LOOPBACK_CALLBACK, _secret())
            replies.append(internal)
            if _accepted(internal):
                result.add(
                    "events_extension",
                    "HIGH",
                    "Webhook callback not checked for internal addresses",
                    "SEP-3415 requires callback validation and says servers should "
                    "reject addresses that are not globally routable. This server "
                    "accepted or tried its own loopback, so a subscriber can aim its "
                    "deliveries at internal services.",
                    evidence=f"event={name} callback={_LOOPBACK_CALLBACK}",
                    taxonomy_id=_SSRF_TAXONOMY_ID,
                )
        leaked = next((r for r in map(_leaked_reason, replies) if r), "")
        if leaked:
            result.add(
                "events_extension",
                "MEDIUM",
                "Callback errors expose endpoint responses",
                "SEP-3415 limits a CallbackEndpointError to a fixed reason "
                "category. Returning what the endpoint said makes the server a "
                "response oracle for any URL a caller names.",
                evidence=f"event={name} reason={leaked!r}",
            )
    finally:
        for sub in created:
            params = {"name": name, "arguments": args, "delivery": {"url": sub.url}}
            _send(session, result, "events/unsubscribe", params, sub.anonymous)


def _probe_poll(session: MCPSessionProtocol, result: TargetResult, event: dict[str, Any]) -> None:
    name = str(event["name"])
    params = {"name": name, "arguments": _build_safe_args(event), "cursor": None}
    if _succeeded(_send(session, result, "events/poll", params, anonymous=True)):
        result.add(
            "events_extension",
            "HIGH",
            "Event data readable without credentials",
            "With the scan's Authorization header removed, events/poll still "
            "returned this server's events: another tenant can read them.",
            evidence=f"event={name}",
            taxonomy_id="MCP-T11",
        )
