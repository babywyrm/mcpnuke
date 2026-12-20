"""Grade JWTs that appear in server output (MCP-T26).

``response_credentials`` already reports the leak. This check grades the
token's algorithm, claims, TTL, and weak key with the same logic as the
presented-token path. The leaked token is never written to ``_raw_token``,
never sent back to the server, and never used for DPoP.
"""

from __future__ import annotations

import json
import re

from mcpnuke.checks.base import resource_blocks, time_check
from mcpnuke.checks.jwt_validation import (
    check_jwt_algorithm,
    check_jwt_audience,
    check_jwt_issuer,
    check_jwt_token_id,
    check_jwt_ttl,
    check_jwt_weak_key,
)
from mcpnuke.checks.tool_probes import (
    _build_safe_args,
    _call_tool,
    _response_text,
    _should_invoke,
)
from mcpnuke.core.models import ProbeOpts, TargetResult
from mcpnuke.core.transports.base import MCPSessionProtocol
from mcpnuke.patterns.credentials import STRUCTURAL_CREDENTIALS, compile_patterns

_TAXONOMY_ID: str = "MCP-T26"
_SIG_TAIL: re.Pattern[str] = re.compile(r"\.[A-Za-z0-9_\-]+")
_EVIDENCE_PREFIX: int = 200


def _jwt_pattern() -> re.Pattern[str]:
    for pattern, name in compile_patterns(STRUCTURAL_CREDENTIALS):
        if name == "jwt_token":
            return pattern
    raise RuntimeError("jwt_token pattern missing from STRUCTURAL_CREDENTIALS")


def extract_jwts(text: str) -> list[str]:
    """Return distinct JWTs, extending the two-segment match with a signature."""
    found: list[str] = []
    seen: set[str] = set()
    for match in _jwt_pattern().finditer(text):
        token = match.group()
        tail = _SIG_TAIL.match(text, match.end())
        if tail:
            token = token + tail.group()
        if token not in seen:
            seen.add(token)
            found.append(token)
    return found


def _grade_leaked_token(
    result: TargetResult,
    token: str,
    source: str,
    probe_opts: ProbeOpts | None,
) -> None:
    scratch = TargetResult(url=result.url)
    scratch.auth_context["_raw_token"] = token
    check_jwt_algorithm(scratch)
    check_jwt_issuer(scratch)
    check_jwt_audience(scratch)
    check_jwt_token_id(scratch)
    check_jwt_ttl(scratch, probe_opts=probe_opts)
    check_jwt_weak_key(scratch)
    for finding in scratch.findings:
        result.add(
            finding.check,
            finding.severity,
            f"{finding.title} (token from {source})",
            finding.detail,
            evidence=(finding.evidence or token)[:_EVIDENCE_PREFIX],
            taxonomy_id=finding.taxonomy_id or _TAXONOMY_ID,
        )


def _collect_texts(
    result: TargetResult,
    session: MCPSessionProtocol | None,
    opts: ProbeOpts,
) -> list[tuple[str, str]]:
    blobs: list[tuple[str, str]] = []
    if result.server_info:
        blobs.append(("output", json.dumps(result.server_info, default=str)))
    if opts.get("no_invoke"):
        return blobs
    cache = opts.get("_response_cache", {})
    if session is not None:
        for tool in result.tools:
            if not _should_invoke(tool, opts):
                continue
            name = str(tool.get("name", ""))
            text = cache.get(name)
            if text is None:
                resp = _call_tool(session, name, _build_safe_args(tool))
                text = _response_text(resp)
            if text:
                blobs.append(("output", text))
        for resource in result.resources:
            uri = str(resource.get("uri", ""))
            try:
                resp = session.call("resources/read", {"uri": uri}, timeout=15)
            except Exception:
                continue
            for text, blob in resource_blocks(resp):
                body = text or blob
                if body:
                    blobs.append(("output", body))
    elif cache:
        for text in cache.values():
            if text:
                blobs.append(("output", text))
    return blobs


def check_jwt_from_output(
    result: TargetResult,
    session: MCPSessionProtocol | None = None,
    probe_opts: ProbeOpts | None = None,
) -> None:
    opts = probe_opts or {}
    presented = result.auth_context.get("_raw_token")
    with time_check("jwt_from_output", result):
        seen: set[str] = set()
        for source, text in _collect_texts(result, session, opts):
            for token in extract_jwts(text):
                if token in seen:
                    continue
                seen.add(token)
                if presented and token == presented:
                    continue
                _grade_leaked_token(result, token, source, probe_opts)
