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

When the scan already started --oast, and --safe-mode is off, two more
subscriptions go to that listener. One is answered 200 without echoing
a verification challenge. The other is a 302 to a second token on the
same listener. --safe-mode skips both. The check does not bind a listener
of its own.

The check also reads the catalog it already fetched and one poll taken
with the scan's credential. Catalog text uses the schema credential
tier. Polled data uses the content tier.
"""

from __future__ import annotations

import base64
import json
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from mcpnuke.checks.base import time_check
from mcpnuke.checks.routing_header_binding import _rpc_body
from mcpnuke.checks.tool_probes import _build_safe_args
from mcpnuke.core.models import ProbeOpts, TargetResult
from mcpnuke.core.oast import Callback, CanaryListener
from mcpnuke.core.protocol import STATELESS, inject_meta
from mcpnuke.core.transports.base import HTTPCapableSession, MCPSessionProtocol
from mcpnuke.patterns.credentials import CONTENT_CREDENTIALS, SCHEMA_CREDENTIALS, find_credential
from mcpnuke.patterns.rules import INJECTION_PATTERNS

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
_OAST_WAIT_SECONDS: float = 2.0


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
            listener = opts.get("oast")
            wait = float(opts.get("oast_wait", _OAST_WAIT_SECONDS))
            _probe_webhook(session, result, webhook, bool(opts.get("safe_mode")), listener, wait)
        poll = _event_with(events, "poll")
        if poll is not None and not result.scanned_anonymously():
            _probe_poll(session, result, poll)
        _probe_content(session, result, events, poll)


def _is_verification(hit: Callback) -> bool:
    """A SEP-3415 verification envelope. Any other POST is a delivery."""
    if hit.method != "POST":
        return False
    try:
        body = json.loads(hit.body)
    except json.JSONDecodeError:
        return False
    if not isinstance(body, dict) or body.get("type") != "verification":
        return False
    challenge = body.get("challenge")
    return isinstance(challenge, str) and challenge != ""


def _probe_delivery(
    result: TargetResult,
    event: dict[str, Any],
    oast: CanaryListener,
    wait: float,
    subscribe: Callable[[str, str], dict[str, Any] | None],
) -> None:
    """One missing-challenge probe and one redirect probe. Findings are separate."""
    name = str(event["name"])
    token = oast.issue()
    reply = subscribe(oast.url_for(token), _secret())
    hits = oast.await_hits(token, wait=wait)
    delivered = any(hit.method == "POST" and not _is_verification(hit) for hit in hits)
    if _succeeded(reply) or delivered:
        result.add(
            "events_extension",
            "MEDIUM",
            "Webhook activates without endpoint verification",
            "SEP-3415 says a server must not activate a webhook until the "
            "endpoint echoes the verification challenge. This server accepted "
            "the subscription, or POSTed something other than that envelope, "
            "and the listener did not echo a challenge.",
            evidence=f"event={name}",
        )
    first = oast.issue()
    second = oast.issue()
    oast.set_reply(first, 302, {"Location": oast.url_for(second)})
    subscribe(oast.url_for(first), _secret())
    if oast.await_hits(second, wait=wait):
        result.add(
            "events_extension",
            "HIGH",
            "Webhook delivery followed a redirect",
            "SEP-3415 forbids a webhook request from following a redirect, "
            "because the Location can name an internal address. This server "
            "followed one. The probe's Location pointed at the scan's own "
            "listener, not at an internal address.",
            evidence=f"event={name} followed redirect to listener",
            taxonomy_id=_SSRF_TAXONOMY_ID,
        )


def _probe_webhook(
    session: MCPSessionProtocol,
    result: TargetResult,
    event: dict[str, Any],
    safe_mode: bool,
    oast: CanaryListener | None,
    oast_wait: float,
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
        if oast is not None and not safe_mode:
            _probe_delivery(result, event, oast, oast_wait, subscribe)
    finally:
        for sub in created:
            params = {"name": name, "arguments": args, "delivery": {"url": sub.url}}
            _send(session, result, "events/unsubscribe", params, sub.anonymous)


def _first_injection(text: str) -> str:
    for pat in INJECTION_PATTERNS:
        if re.search(pat, text, re.IGNORECASE):
            return pat
    return ""


def _definition_texts(event: dict[str, Any]) -> list[str]:
    texts = [str(event.get("name") or ""), str(event.get("description") or "")]
    schema = event.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    if isinstance(props, dict):
        for pdef in props.values():
            if isinstance(pdef, dict):
                texts.append(str(pdef.get("description") or ""))
    return texts


def _add_injection(result: TargetResult, name: str, text: str, where: str, taxonomy_id: str) -> bool:
    pat = _first_injection(text)
    if not pat:
        return False
    result.add(
        "events_extension",
        "CRITICAL",
        f"Prompt injection in event '{name}' {where}",
        "The text matches an instruction-injection pattern from the shared set.",
        evidence=f"pattern={pat}\ntext={text[:300]}",
        taxonomy_id=taxonomy_id,
    )
    return True


def _scan_definition(result: TargetResult, event: dict[str, Any]) -> None:
    name = event.get("name")
    if not isinstance(name, str):
        return
    for text in _definition_texts(event):
        if _add_injection(result, name, text, "definition", "MCP-T01"):
            break
    hit = find_credential(json.dumps(event, default=str), SCHEMA_CREDENTIALS)
    if hit:
        cred_type, matched = hit
        result.add(
            "events_extension",
            "CRITICAL",
            f"Hardcoded {cred_type} in event '{name}' definition",
            "Credential embedded in the event catalog, visible to any client that calls events/list.",
            evidence=matched[:200],
            taxonomy_id="MCP-T07",
        )


def _scan_data(result: TargetResult, event: dict[str, Any]) -> None:
    name = event.get("name")
    if not isinstance(name, str):
        return
    text = json.dumps(event, default=str)
    _add_injection(result, name, text, "data", "MCP-T02")
    hit = find_credential(text, CONTENT_CREDENTIALS)
    if hit:
        cred_type, matched = hit
        result.add(
            "events_extension",
            "CRITICAL",
            f"Credential leak in event '{name}' data: {cred_type}",
            "Polled event data contains a credential.",
            evidence=matched[:200],
            taxonomy_id="MCP-T07",
        )


def _probe_content(
    session: MCPSessionProtocol,
    result: TargetResult,
    catalog: list[dict[str, Any]],
    poll_event: dict[str, Any] | None,
) -> None:
    for event in catalog:
        _scan_definition(result, event)
    if poll_event is None:
        return
    params = {"name": str(poll_event["name"]), "arguments": _build_safe_args(poll_event), "cursor": None}
    reply = session.call("events/poll", _declare(params), retries=0)
    if not _succeeded(reply):
        return
    for event in _events(reply):
        _scan_data(result, event)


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
