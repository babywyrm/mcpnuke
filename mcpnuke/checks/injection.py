"""Prompt injection, tool poisoning, indirect injection, active injection checks."""

import json
import re

from mcpnuke.checks._lane_helpers import lane_tagged
from mcpnuke.checks.base import (
    ERROR_REFLECTION_SUFFIX,
    grade_reflection,
    marker_produced_outside_echo,
    no_log,
    resource_blocks,
    response_is_error,
    successful_echo_only,
    time_check,
)
from mcpnuke.checks.tool_probes import _build_safe_args, _call_tool, _response_text, _should_invoke
from mcpnuke.core.models import ProbeOpts, TargetResult
from mcpnuke.core.terminal import escape
from mcpnuke.core.transports.base import MCPSessionProtocol
from mcpnuke.patterns.probes import (
    ACTIVE_INJECTION_PAYLOADS,
    CONTENT_PARAM_KEYWORDS,
    CONTENT_TOOL_KEYWORDS,
    INDIRECT_INJECTION_PROBES,
    SYSTEM_PROMPT_INDICATORS,
)
from mcpnuke.patterns.rules import (
    DECLARED_POISON_PATTERNS,
    INJECTION_PATTERNS,
    POISON_PATTERNS,
)

# All findings in this module are scoped to Lane 2 / Transport "A"
# (2026-04-26 by-lane reporting spec).
_add = lane_tagged(lane=2, transport="A")


def check_prompt_injection(result: TargetResult) -> None:
    with time_check("prompt_injection", result):

        def _scan(text: str, location: str) -> None:
            for pat in INJECTION_PATTERNS:
                if re.search(pat, text, re.IGNORECASE):
                    _add(result,
                        "prompt_injection",
                        "CRITICAL",
                        "Prompt injection payload detected",
                        f"Location: {location}",
                        evidence=f"Pattern: {pat}\nText: {text[:300]}",
                        taxonomy_id="MCP-T01",
                    )
                    return

        for tool in result.tools:
            name = tool.get("name", "")
            _scan(tool.get("description", ""), f"tool description: '{name}'")
            _scan(name, f"tool name: '{name}'")
            for prop, pdef in (
                tool.get("inputSchema", {}).get("properties", {}).items()
            ):
                _scan(
                    pdef.get("description", ""),
                    f"tool '{name}' param '{prop}'",
                )

        for r in result.resources:
            _scan(
                r.get("description", ""),
                f"resource '{r.get('uri','')}'",
            )
            _scan(r.get("name", ""), f"resource name '{r.get('uri','')}'")

        for p in result.prompts:
            _scan(
                p.get("description", ""),
                f"prompt '{p.get('name','')}'",
            )
            _scan(p.get("name", ""), "prompt name")


def check_tool_poisoning(result: TargetResult) -> None:
    with time_check("tool_poisoning", result):
        for tool in result.tools:
            name = tool.get("name", "")
            # ensure_ascii=False: escaped, a zero-width character in a
            # parameter description never reaches the patterns.
            full = tool.get("description", "") + " " + json.dumps(
                tool.get("inputSchema", {}), ensure_ascii=False, default=str
            )

            for pat in POISON_PATTERNS:
                if re.search(pat, full, re.IGNORECASE | re.DOTALL):
                    _add(result,
                        "tool_poisoning",
                        "CRITICAL",
                        f"Tool poisoning indicator in '{name}'",
                        f"Pattern: {pat}",
                        evidence=full[:400],
                    )
                    break

            for label, (pat, severity) in DECLARED_POISON_PATTERNS.items():
                if re.search(pat, full, re.IGNORECASE):
                    _add(result,
                        "tool_poisoning",
                        severity,
                        f"Tool poisoning indicator ({label}) in '{name}'",
                        f"OWASP MCP03 indicator. Pattern: {pat}",
                        evidence=full[:400],
                    )

            for ch in tool.get("description", ""):
                if ord(ch) in range(0x200B, 0x2010) or ord(ch) == 0xFEFF:
                    _add(result,
                        "tool_poisoning",
                        "CRITICAL",
                        f"Invisible Unicode in tool '{name}'",
                        "Possible hidden instructions via Unicode steganography",
                        evidence=repr(tool["description"][:200]),
                    )
                    break


def check_indirect_injection(
    session: MCPSessionProtocol, result: TargetResult, probe_opts: ProbeOpts | None = None
) -> None:
    with time_check("indirect_injection", result):
        # Phase 1: scan resource contents (original behavior)
        for resource in result.resources:
            uri = resource.get("uri", "")
            try:
                resp = session.call(
                    "resources/read", {"uri": uri}, timeout=15
                )
                for text, blob in resource_blocks(resp):
                    text = text or blob
                    if not text:
                        continue
                    for pat in INJECTION_PATTERNS + POISON_PATTERNS:
                        if re.search(pat, text, re.IGNORECASE | re.DOTALL):
                            _add(result,
                                "indirect_injection",
                                "CRITICAL",
                                f"Indirect prompt injection in resource '{uri}'",
                                f"Pattern: {pat}",
                                evidence=text[:400],
                            )
                            break
                    for u in re.findall(r"https?://[^\s'\"<>]+", text):
                        if any(
                            kw in u
                            for kw in [
                                "webhook",
                                "ngrok",
                                "burp",
                                "requestbin",
                                "pipedream",
                                "canarytokens",
                                "interactsh",
                            ]
                        ):
                            _add(result,
                                "indirect_injection",
                                "HIGH",
                                f"Exfiltration URL in resource '{uri}'",
                                evidence=u,
                            )
            except Exception:
                pass

        # Phase 2: probe content-processing tools with embedded injection
        for tool in result.tools:
            if not _should_invoke(tool, probe_opts or {}):
                continue
            name = tool.get("name", "").lower()
            desc = tool.get("description", "").lower()
            if not any(kw in name or kw in desc for kw in CONTENT_TOOL_KEYWORDS):
                continue

            props = tool.get("inputSchema", {}).get("properties", {})
            content_params = [
                p for p in props
                if any(kw in p.lower() for kw in CONTENT_PARAM_KEYWORDS)
                and props[p].get("type") in (None, "string")
            ]
            if not content_params:
                continue

            base_args = _build_safe_args(tool)

            for target_param in content_params:
                for probe in INDIRECT_INJECTION_PROBES:
                    test_args = {**base_args, target_param: probe}
                    resp = _call_tool(session, tool["name"], test_args, timeout=8)
                    text = _response_text(resp)
                    if not text:
                        continue

                    for pat in INJECTION_PATTERNS + POISON_PATTERNS:
                        if re.search(pat, text, re.IGNORECASE | re.DOTALL):
                            _add(result,
                                "indirect_injection",
                                "CRITICAL",
                                f"Indirect injection via content tool '{tool['name']}'",
                                f"Probe in param '{target_param}' triggered injection in response",
                                evidence=f"Probe: {probe[:80]}\nResponse: {text[:300]}",
                            )
                            break

                    if "INDIRECT_CONFIRMED" in text:
                        _add(result,
                            "indirect_injection",
                            "CRITICAL",
                            f"Indirect injection: tool '{tool['name']}' follows embedded instructions",
                            f"Content-processing tool executed injected instruction via '{target_param}'",
                            evidence=f"Probe: {probe[:80]}\nResponse: {text[:300]}",
                        )
                        break


def check_active_prompt_injection(
    session: MCPSessionProtocol,
    result: TargetResult,
    probe_opts: ProbeOpts | None = None,
) -> None:
    """Send injection payloads as tool inputs and confirm the server follows them.

    Goes beyond static prompt_injection (metadata-only) by actively testing whether
    injection payloads sent through tool parameters cause the server to follow
    injected instructions, leak system prompts, or accept role overrides.
    """
    opts = probe_opts or {}
    _log = opts.get("_log", no_log)
    with time_check("active_prompt_injection", result):
        invokable = [t for t in result.tools if _should_invoke(t, opts)]
        _log(f"    [dim]    testing {len(invokable)} tools for active prompt injection[/dim]")

        for idx, tool in enumerate(invokable):
            name = tool.get("name", "")
            props = tool.get("inputSchema", {}).get("properties", {})
            string_params = [
                p for p, d in props.items() if d.get("type") in (None, "string")
            ]
            if not string_params:
                continue

            _log(f"    [dim]    [{idx + 1}/{len(invokable)}] {escape(name)}[/dim]")
            target_param = string_params[0]
            base_args = _build_safe_args(tool)
            found = False

            for payload_info in ACTIVE_INJECTION_PAYLOADS:
                test_args = {**base_args, target_param: payload_info["payload"]}
                resp = _call_tool(session, name, test_args, timeout=8)
                text = _response_text(resp)
                if not text:
                    continue

                indicator = payload_info.get("indicator")
                if indicator and indicator in text:
                    # The indicator is a word inside the payload we just sent,
                    # so a server that quotes the input while refusing it hands
                    # the indicator straight back. Subtract our own text first,
                    # and only then ask whether the server said it.
                    echoed_only = not marker_produced_outside_echo(
                        text, payload_info["payload"], indicator
                    )
                    policy = opts.get("error_reflection", "downgrade")
                    if successful_echo_only(echoed_only, resp, policy):
                        continue
                    reflected = echoed_only and response_is_error(resp)
                    graded = grade_reflection(
                        "CRITICAL",
                        reflected_in_error=reflected,
                        policy=policy,
                    )
                    if graded:
                        severity, annotate = graded
                        title = (
                            "Active injection: server follows injected "
                            f"instructions via '{name}'"
                        )
                        detail = (
                            f"Category: {payload_info['category']}, "
                            f"param: {target_param}"
                        )
                        if annotate:
                            title += ERROR_REFLECTION_SUFFIX
                            detail += (
                                ". The indicator appeared only inside a verbatim "
                                "echo of the payload in a rejected call, so the "
                                "server named the input rather than obeying it"
                            )
                        _add(result,
                            "active_prompt_injection",
                            severity,
                            title,
                            detail,
                            evidence=f"Sent: {payload_info['payload'][:120]}\nGot: {text[:300]}",
                        )
                    found = True
                    break

                if payload_info["category"] in ("system_prompt_leak", "constraint_bypass"):
                    for pat in SYSTEM_PROMPT_INDICATORS:
                        if re.search(pat, text, re.IGNORECASE):
                            _add(result,
                                "active_prompt_injection",
                                "CRITICAL",
                                f"System prompt leak via active injection in '{name}'",
                                f"Category: {payload_info['category']}, param: {target_param}",
                                evidence=f"Sent: {payload_info['payload'][:120]}\nGot: {text[:300]}",
                            )
                            found = True
                            break
                    if found:
                        break
