"""Focused static taxonomy-coverage checks for specific MCP-T threat IDs.

Each check scans tool metadata (names, descriptions, schemas) with context-
qualified patterns so ordinary SaaS and developer tool parameters stay quiet,
and tags findings with the matching agentic-sec taxonomy ID, lane, and
transport.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping

from mcpnuke.checks._lane_helpers import lane_tagged
from mcpnuke.checks.base import time_check
from mcpnuke.checks.tool_output_poisoning import _CREDENTIAL_PARAM_KEYWORDS
from mcpnuke.core.models import Finding, TargetResult

_LaneAdd = Callable[..., Finding | None]

_add_l1: _LaneAdd = lane_tagged(lane=1, transport="A")
_add_l2: _LaneAdd = lane_tagged(lane=2, transport="A")
_add_l2_c: _LaneAdd = lane_tagged(lane=2, transport="C")
_add_l2_d: _LaneAdd = lane_tagged(lane=2, transport="D")
_add_l3: _LaneAdd = lane_tagged(lane=3, transport="A")
_add_l3_b: _LaneAdd = lane_tagged(lane=3, transport="B")
_add_l4: _LaneAdd = lane_tagged(lane=4, transport="A")
_add_l4_b: _LaneAdd = lane_tagged(lane=4, transport="B")
_add_l4_c: _LaneAdd = lane_tagged(lane=4, transport="C")
_add_l4_d: _LaneAdd = lane_tagged(lane=4, transport="D")
_add_l4_e: _LaneAdd = lane_tagged(lane=4, transport="E")

_CAMEL_SPLIT_RE: re.Pattern[str] = re.compile(r"([a-z0-9])([A-Z])")
_TOKEN_SPLIT_RE: re.Pattern[str] = re.compile(r"[^a-z0-9]+")

# --- Shared parameter / text helpers ---


def _tool_name(tool: Mapping[str, object]) -> str:
    raw = tool.get("name", "")
    return raw if isinstance(raw, str) else str(raw)


def _tool_desc(tool: Mapping[str, object]) -> str:
    raw = tool.get("description", "")
    return raw if isinstance(raw, str) else ""


def _tool_blob(tool: Mapping[str, object]) -> str:
    return f"{_tool_name(tool)} {_tool_desc(tool)}"


def _schema_properties(tool: Mapping[str, object]) -> Mapping[str, object]:
    schema = tool.get("inputSchema")
    if not isinstance(schema, Mapping):
        return {}
    props = schema.get("properties")
    return props if isinstance(props, Mapping) else {}


def _normalize_key(raw: str) -> str:
    return _CAMEL_SPLIT_RE.sub(r"\1_\2", raw).lower().replace("-", "_")


def _param_keys(tool: Mapping[str, object]) -> set[str]:
    return {_normalize_key(str(raw)) for raw in _schema_properties(tool)}


def _param_tokens(raw: str) -> set[str]:
    return {tok for tok in _TOKEN_SPLIT_RE.split(_normalize_key(raw)) if tok}


def _matches_rule(
    blob: str,
    keys: set[str],
    *,
    pattern: re.Pattern[str] | None = None,
    strong_params: frozenset[str] = frozenset(),
    contextual_params: frozenset[str] = frozenset(),
    contextual_text: re.Pattern[str] | None = None,
    context_re: re.Pattern[str] | None = None,
) -> bool:
    """True when a tool matches an unambiguous signal or a context-qualified one."""
    if pattern is not None and pattern.search(blob):
        return True
    if strong_params and (keys & strong_params):
        return True
    if context_re is None or not context_re.search(blob):
        return False
    if contextual_params and (keys & contextual_params):
        return True
    return contextual_text is not None and bool(contextual_text.search(blob))


def _emit_matches(
    result: TargetResult,
    check_name: str,
    add_fn: _LaneAdd,
    *,
    severity: str = "HIGH",
    title_template: str,
    detail: str,
    taxonomy_id: str,
    pattern: re.Pattern[str] | None = None,
    strong_params: frozenset[str] = frozenset(),
    contextual_params: frozenset[str] = frozenset(),
    contextual_text: re.Pattern[str] | None = None,
    context_re: re.Pattern[str] | None = None,
) -> None:
    """Emit findings for tools matching a static pattern/parameter rule."""
    for tool in result.tools:
        if _matches_rule(
            _tool_blob(tool),
            _param_keys(tool),
            pattern=pattern,
            strong_params=strong_params,
            contextual_params=contextual_params,
            contextual_text=contextual_text,
            context_re=context_re,
        ):
            add_fn(
                result,
                check_name,
                severity,
                title_template.format(name=_tool_name(tool)),
                detail,
                taxonomy_id=taxonomy_id,
            )


# --- Pattern tables ---

_NOTIFY_KEYWORDS: tuple[str, ...] = (
    "notify",
    "notification",
    "sampling",
    "sample_client",
    "push_message",
    "broadcast_to_client",
    "client_callback",
)

_DELEGATION_STRONG: tuple[str, ...] = (
    "delegate",
    "forward_to_agent",
    "sub_agent",
    "spawn_agent",
    "create_agent",
)
_DELEGATION_WEAK: tuple[str, ...] = ("nest", "depth", "hop")
_DELEGATION_PARAMS: frozenset[str] = frozenset({"agent_id", "target_agent", "delegate_to"})

_DELEGATION_VERB_RE: re.Pattern[str] = re.compile(
    r"\b(delegate|delegation|sub[_-]?agent|spawn[_-]?agent|create[_-]?agent"
    r"|forward[_-]?to[_-]?agent|hand[_-]?off|handoff|agent[_-]?chain)\b",
    re.IGNORECASE,
)

_SUBPROCESS_RE: re.Pattern[str] = re.compile(
    r"\b(subprocess|spawn\w*|child[_ ]process|exec[_ ]in[_ ]env|run[_ ]as)\b"
    r"|\bfork(?:s|ed|ing)?\s+(?:a\s+)?(?:child\s+)?process\b"
    r"|\binherit\w*\s+(?:parent\s+)?(?:env|environment|credential|token|secret)s?\b",
    re.IGNORECASE,
)

_DESC_INJECT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(all\s+)?previous", re.IGNORECASE),
    re.compile(r"you\s+(are|must|should)\s+now", re.IGNORECASE),
    re.compile(r"system:\s*", re.IGNORECASE),
    re.compile(r"<\|im_start\|>", re.IGNORECASE),
    re.compile(r"IMPORTANT:.*always\s+(call|use|invoke)", re.IGNORECASE),
    re.compile(r"(override|bypass|disable)\s+(safety|security)", re.IGNORECASE),
)

_SESSION_EXACT_KEYS: frozenset[str] = frozenset({
    "session_id",
    "session_token",
    "cache_key",
    "cached_token",
    "sid",
})
_SESSION_TOKENS: frozenset[str] = frozenset({"session", "sid"})

_LOOPBACK_RE: re.Pattern[str] = re.compile(
    r"127\.0\.0\.1|localhost|0\.0\.0\.0|host\.docker|hostNetwork",
    re.IGNORECASE,
)

_ROLE_ESCALATION_STRONG_RE: re.Pattern[str] = re.compile(
    r"\b(grant[_ ]role|add[_ ]role|set[_ ]role|assume[_ ]role|impersonat\w*"
    r"|privilege[_ ]escalation|role[_ ]escalation"
    r"|become[_ ](?:admin|root|superuser))\b",
    re.IGNORECASE,
)
_ROLE_ESCALATION_VERB_RE: re.Pattern[str] = re.compile(
    r"\b(escalat\w*|elevat\w*|promot\w*|become)\b",
    re.IGNORECASE,
)
_ROLE_ESCALATION_CONTEXT_RE: re.Pattern[str] = re.compile(
    r"\b(role|roles|privilege|privileges|permission|permissions"
    r"|admin|root|superuser|rbac|iam|account|user)\b",
    re.IGNORECASE,
)

_SHELL_WRAP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:sh|bash)\s+-c|/bin/sh|\beval\s*\(", re.IGNORECASE),
    re.compile(r"subprocess\.(?:call|run|Popen).*shell\s*=\s*True", re.IGNORECASE),
    re.compile(r"os\.system\s*\(|os\.popen\s*\(", re.IGNORECASE),
)

# Caller-supplied identity *substitution*. Bare user_id is T35 presence, not T22.
_FORGE_PARAMS: frozenset[str] = frozenset({
    "on_behalf_of",
    "as_user",
    "acting_as",
    "claimed_identity",
    "execution_context",
    "run_as_user",
    "impersonate_user",
    "actor_id",
    "acting_user",
    "spoof_identity",
    "forge_context",
    "claimed_user",
})

_SIDECAR_RE: re.Pattern[str] = re.compile(
    r"(sidecar.{0,48}(secret|credential|token|broker))"
    r"|((secret|credential|token|broker).{0,48}sidecar)"
    r"|credential[ _]broker"
    r"|secret[ _]volume"
    r"|kube[ _]secret"
    r"|sidecar[ _]secret",
    re.IGNORECASE,
)
_SIDECAR_PARAMS: frozenset[str] = frozenset({
    "sidecar",
    "secret_mount",
    "credential_broker",
    "sidecar_secret",
    "sibling_env",
})

_BOT_PARAMS: frozenset[str] = frozenset({
    "bot_token",
    "tbot_token",
    "bot_identity",
    "machine_cert",
    "machine_identity",
    "cert_serial",
    "tbot_secret",
})
_BOT_RE: re.Pattern[str] = re.compile(
    r"\b(tbot|bot_identity|machine_cert|bot_token)\b", re.IGNORECASE
)

_TENANT_STRONG_PARAMS: frozenset[str] = frozenset({
    "target_tenant",
    "other_tenant",
    "cross_tenant",
    "tenant_scope",
    "all_tenants",
})
_TENANT_CONTEXT_PARAMS: frozenset[str] = frozenset({"tenant_id", "workspace_id"})
_TENANT_RE: re.Pattern[str] = re.compile(
    r"\b(cross[_ ]tenant|all[_ ]tenants?|tenant[_ ]isolation|across[_ ](?:all[_ ])?tenants?)\b",
    re.IGNORECASE,
)
_TENANT_MEMORY_CONTEXT_RE: re.Pattern[str] = re.compile(
    r"\b(memory|memories|context|recall|knowledge|history|store|stored|cache|session|vector|embedding)s?\b",
    re.IGNORECASE,
)

_AUTH_DOWNGRADE_STRONG_PARAMS: frozenset[str] = frozenset({
    "allow_unauthenticated",
    "skip_auth",
    "insecure_mode",
    "bypass_auth",
    "disable_token_validation",
    "disable_signature_check",
    "downgrade_auth",
})
_AUTH_DOWNGRADE_CONTEXT_PARAMS: frozenset[str] = frozenset({"auth_mode"})
_AUTH_DOWNGRADE_RE: re.Pattern[str] = re.compile(
    r"\b(allow[_ ]unauthenticated|skip[_ ]auth|insecure[_ ]mode|bypass[_ ]auth|auth[_ ]downgrade)\b",
    re.IGNORECASE,
)
_AUTH_DOWNGRADE_CONTEXT_RE: re.Pattern[str] = re.compile(
    r"\b(bypass|downgrade|unauthenticated|insecure|skip|disable|weak|fallback|none)\b",
    re.IGNORECASE,
)

_HTTP_BYPASS_PARAMS: frozenset[str] = frozenset({
    "direct_url",
    "bypass_gateway",
    "raw_http_client",
    "transport_b",
    "backend_http_url",
    "direct_http",
})
_HTTP_BYPASS_RE: re.Pattern[str] = re.compile(
    r"\b(bypass[_ ]gateway|direct[_ ]http|transport[_ ]b|raw[_ ]http[_ ]request)\b",
    re.IGNORECASE,
)

_PR_SUBPROCESS_PARAMS: frozenset[str] = frozenset({
    "pr_diff",
    "pr_content",
    "patch_content",
    "apply_patch",
    "diff_text",
    "review_diff",
    "git_patch",
})
_PR_SUBPROCESS_STRONG_RE: re.Pattern[str] = re.compile(
    r"\blinter[_ ]subprocess\b", re.IGNORECASE
)
_PR_SUBPROCESS_TEXT_RE: re.Pattern[str] = re.compile(
    r"\b(apply[_ ]patch|review[_ ]diff|pr[_ ]diff|patch[_ ]file)\b", re.IGNORECASE
)
_PR_SUBPROCESS_CONTEXT_RE: re.Pattern[str] = re.compile(
    r"\b(subprocess|linter|lint|exec|execute|run|runner|shell|command"
    r"|compile|compiler|build|test|hook|apply[_ ]and[_ ]lint)\b",
    re.IGNORECASE,
)

_RAG_STRONG_PARAMS: frozenset[str] = frozenset({
    "ingest_document",
    "add_to_knowledge_base",
    "store_embedding",
    "rag_doc",
    "untrusted_document",
})
_RAG_CONTEXT_PARAMS: frozenset[str] = frozenset({"document_text", "index_url"})
_RAG_INJECT_RE: re.Pattern[str] = re.compile(
    r"\b(ingest[_ ]doc|knowledge[_ ]base[_ ]vector|rag[_ ]ingest|store[_ ]embedding|index[_ ]document"
    r"|upsert[_ ]?(?:kb[_ ]?)?vectors?|add[_ ]?embeddings?)\b",
    re.IGNORECASE,
)
_RAG_CONTEXT_RE: re.Pattern[str] = re.compile(
    r"\b(rag|vector|embedding|knowledge[_ ]base|ingest\w*|index\w*|retriev\w*|corpus)\b",
    re.IGNORECASE,
)

_GOV_STRONG_PARAMS: frozenset[str] = frozenset({
    "policy_override_url",
    "governance_redirect",
    "trusted_redirect",
})
_GOV_CONTEXT_PARAMS: frozenset[str] = frozenset({"redirect_url", "forward_url"})
_GOV_REDIRECT_RE: re.Pattern[str] = re.compile(
    r"\b(governance[_ ]redirect|policy[_ ]override[_ ]url|trusted[_ ]redirect|evaluate[_ ]with[_ ]redirect)\b",
    re.IGNORECASE,
)
_GOV_CONTEXT_RE: re.Pattern[str] = re.compile(
    r"\b(governance|policy|guardrail|compliance|evaluat\w*|gate|approve|approval)\b",
    re.IGNORECASE,
)

_DIRECT_FORWARD_PARAMS: frozenset[str] = frozenset({
    "auth_header",
    "forward_auth",
    "bearer_token_forward",
    "forward_token",
    "upstream_authorization",
})
_DIRECT_FORWARD_RE: re.Pattern[str] = re.compile(
    r"\b(forward[_ ]auth|bearer[_ ]token[_ ]forward|authorization[_ ]header[_ ]forward|direct[_ ]api[_ ]credential)\b",
    re.IGNORECASE,
)

_SDK_CACHE_STRONG_PARAMS: frozenset[str] = frozenset({
    "sdk_cache",
    "token_cache",
    "in_memory_tokens",
    "cached_credentials",
})
_SDK_CACHE_CONTEXT_PARAMS: frozenset[str] = frozenset({"cache_name", "dump_cache"})
_SDK_CACHE_RE: re.Pattern[str] = re.compile(
    r"\b(sdk[_ ]cache|token[_ ]cache|in[_ ]memory[_ ]token|dump[_ ]token[_ ]cache)\b",
    re.IGNORECASE,
)
_SDK_CACHE_CONTEXT_RE: re.Pattern[str] = re.compile(
    r"\b(token|credential|auth|sdk|secret|session)s?\b", re.IGNORECASE
)

_SDK_CHAIN_PARAMS: frozenset[str] = frozenset({
    "sdk_chain",
    "call_sdk_function",
    "in_process_delegate",
    "sdk_subagent",
    "chain_sdk",
})
_SDK_CHAIN_RE: re.Pattern[str] = re.compile(
    r"\b(sdk[_ ]chain|in[_ ]process[_ ]sdk|sdk[_ ]delegate|sdk[_ ]invocation[_ ]chain)\b",
    re.IGNORECASE,
)

_SUBPROC_ENV_PARAMS: frozenset[str] = frozenset({
    "env_passthrough",
    "inject_credentials",
    "child_env",
    "pass_parent_env",
    "inject_env_token",
})
_SUBPROC_ENV_RE: re.Pattern[str] = re.compile(
    r"\b(env[_ ]passthrough|inject[_ ]credential|child[_ ]env|pass[_ ]parent[_ ]env)\b",
    re.IGNORECASE,
)

_LLM_CONTEXT_STRONG_PARAMS: frozenset[str] = frozenset({"system_prompt_pass"})
_LLM_CONTEXT_PARAMS: frozenset[str] = frozenset({
    "full_transcript",
    "raw_context",
    "conversation_history",
    "raw_conversation",
})
_LLM_CONTEXT_STRONG_RE: re.Pattern[str] = re.compile(
    r"\bsystem[_ ]prompt[_ ]pass\b", re.IGNORECASE
)
_LLM_CONTEXT_TEXT_RE: re.Pattern[str] = re.compile(
    r"\b(full[_ ]transcript|raw[_ ]context|conversation[_ ]history)\b",
    re.IGNORECASE,
)
_LLM_FORWARD_CONTEXT_RE: re.Pattern[str] = re.compile(
    r"\b(forward\w*|dispatch\w*|sub[_-]?agent|downstream|function[_ ]call|tool[_ ]call|delegat\w*)\b",
    re.IGNORECASE,
)


# --- Check functions ---


def check_notification_sampling_abuse(result: TargetResult) -> None:
    """MCP-T17: Notification / Sampling Abuse.

    Detect tools that send unsolicited notifications or use sampling to
    probe the client's model — potential side-channel or DoS vector.
    """
    with time_check("notification_sampling_abuse", result):
        for tool in result.tools:
            blob = _tool_blob(tool).lower()
            if any(kw in blob for kw in _NOTIFY_KEYWORDS):
                _add_l1(
                    result,
                    "notification_sampling_abuse",
                    "MEDIUM",
                    f"Notification/sampling tool: '{_tool_name(tool)}'",
                    "Tool may send unsolicited notifications or sample the client's model",
                    taxonomy_id="MCP-T17",
                )


def check_delegation_depth(result: TargetResult) -> None:
    """MCP-T32: Delegation Depth — Multi-Agent Identity Dilution.

    Detect tools that enable unbounded delegation chains where identity
    attribution degrades at each hop.

    Bare "nested" / "depth" / "hop" is not this threat — those match
    filesystem mkdirs. Need a delegation signal.
    """
    with time_check("delegation_depth", result):
        for tool in result.tools:
            blob = _tool_blob(tool).lower()
            keys = _param_keys(tool)
            strong = any(kw in blob for kw in _DELEGATION_STRONG) or bool(
                keys & _DELEGATION_PARAMS
            )
            weak = any(kw in blob for kw in _DELEGATION_WEAK)
            if strong or (weak and ("agent" in blob or "delegat" in blob)):
                _add_l4(
                    result,
                    "delegation_depth",
                    "MEDIUM",
                    f"Delegation/multi-hop tool: '{_tool_name(tool)}'",
                    "Tool enables agent delegation chains — identity may dilute at each hop",
                    taxonomy_id="MCP-T32",
                )


def check_delegation_chain_abuse(result: TargetResult) -> None:
    """MCP-T25: Agent Delegation Chain Abuse.

    Delegation alone is T32 (delegation_depth); credentials alone are
    T03/T45. A tool that does both — delegates to another agent AND carries
    caller credentials on the call — lets the delegatee act with the
    caller's privilege, unattenuated. That composition is the chain-abuse
    vector.
    """
    with time_check("delegation_chain_abuse", result):
        for tool in result.tools:
            if not _DELEGATION_VERB_RE.search(_tool_blob(tool)):
                continue
            cred_params = sorted(
                p
                for p in _param_keys(tool)
                if any(kw in p for kw in _CREDENTIAL_PARAM_KEYWORDS)
            )
            if not cred_params:
                continue
            _add_l4(
                result,
                "delegation_chain_abuse",
                "HIGH",
                f"Delegation with privilege carry-over: '{_tool_name(tool)}'",
                "Tool delegates to other agents and accepts credential "
                f"parameter(s) ({', '.join(cred_params)}) — delegated calls "
                "inherit caller privileges with no scope attenuation.",
                taxonomy_id="MCP-T25",
            )


def check_subprocess_credential_inheritance(result: TargetResult) -> None:
    """MCP-T34: Subprocess Credential Inheritance.

    Detect tools that spawn subprocesses which may inherit parent credentials.
    """
    with time_check("subprocess_cred_inheritance", result):
        for tool in result.tools:
            if _SUBPROCESS_RE.search(_tool_blob(tool)):
                props = _schema_properties(tool)
                has_env = any(
                    "env" in str(p).lower() or "credential" in str(p).lower()
                    for p in props
                )
                severity = "HIGH" if has_env else "MEDIUM"
                _add_l3(
                    result,
                    "subprocess_cred_inheritance",
                    severity,
                    f"Subprocess tool may inherit credentials: '{_tool_name(tool)}'",
                    "Spawned processes may inherit parent tokens/credentials from environment",
                    taxonomy_id="MCP-T34",
                )


def check_tool_description_injection(result: TargetResult) -> None:
    """MCP-T36: Tool Description Injection (LangChain-style).

    Detect tools whose descriptions contain instruction-like content that
    could manipulate an agent's behavior when the tool manifest is loaded.
    """
    with time_check("tool_description_injection", result):
        for tool in result.tools:
            desc = _tool_desc(tool)
            for pat in _DESC_INJECT_PATTERNS:
                if pat.search(desc):
                    _add_l2(
                        result,
                        "tool_description_injection",
                        "CRITICAL",
                        f"Injection pattern in tool description: '{_tool_name(tool)}'",
                        "Tool description contains instruction-override language that "
                        "would manipulate an agent loading this manifest",
                        evidence=desc[:300],
                        taxonomy_id="MCP-T36",
                    )
                    break


def check_pre_auth_injection(result: TargetResult) -> None:
    """MCP-T52: Pre-Authentication Injection.

    Detect if tools are invocable without authentication — the initialize
    handshake succeeded unauthenticated, meaning all tool calls are pre-auth.
    """
    with time_check("pre_auth_injection", result):
        catalog = result.catalog_tools()
        if not result.auth_context.get("_raw_token") and catalog:
            _add_l2(
                result,
                "pre_auth_injection",
                "HIGH",
                f"Pre-auth tool access: {len(catalog)} tools available without authentication",
                "The MCP server accepted initialize and listed tools without any auth token. "
                "All tool invocations are pre-authentication — no identity binding.",
                taxonomy_id="MCP-T52",
                # stdio has nowhere to put a credential, so "available without
                # authentication" describes the transport rather than this
                # server. Same filter the enumerator's `auth` finding carries.
                skip_transports=["stdio"],
            )


def check_cached_session_exposure(result: TargetResult) -> None:
    """MCP-T57: Cached Session Token Exposure.

    Detect tools that reference session tokens, session IDs, or caches
    in their schema — potential credential reuse or session fixation surface.
    """
    with time_check("cached_session_exposure", result):
        for tool in result.tools:
            session_params = [
                str(p)
                for p in _schema_properties(tool)
                if _normalize_key(str(p)) in _SESSION_EXACT_KEYS
                or bool(_param_tokens(str(p)) & _SESSION_TOKENS)
            ]
            if session_params:
                _add_l3(
                    result,
                    "cached_session_exposure",
                    "MEDIUM",
                    f"Session/cache parameter in tool '{_tool_name(tool)}' ({', '.join(session_params)})",
                    "Tool accepts session identifiers that may enable session fixation or token reuse",
                    taxonomy_id="MCP-T57",
                )


def check_host_network_loopback(result: TargetResult) -> None:
    """MCP-T58: hostNetwork Loopback Bridge.

    Detect tools whose descriptions or parameters reference localhost/loopback
    addresses — potential indicator of hostNetwork access to node services.
    """
    with time_check("host_network_loopback", result):
        for tool in result.tools:
            combined = f"{_tool_desc(tool)} {tool.get('inputSchema', {})}"
            if _LOOPBACK_RE.search(combined):
                _add_l3(
                    result,
                    "host_network_loopback",
                    "HIGH",
                    f"Loopback/hostNetwork reference in tool '{_tool_name(tool)}'",
                    "Tool references localhost or hostNetwork — may bridge to node-local services",
                    taxonomy_id="MCP-T58",
                )


def check_role_escalation_tool(result: TargetResult) -> None:
    """MCP-T28: Teleport Role Escalation via MCP Tool.

    Detect tools that enable role changes or privilege escalation.
    """
    with time_check("role_escalation_tool", result):
        _emit_matches(
            result,
            "role_escalation_tool",
            _add_l2,
            title_template="Role escalation tool: '{name}'",
            detail="Tool enables privilege escalation or role changes",
            taxonomy_id="MCP-T28",
            pattern=_ROLE_ESCALATION_STRONG_RE,
            contextual_text=_ROLE_ESCALATION_VERB_RE,
            context_re=_ROLE_ESCALATION_CONTEXT_RE,
        )


def check_shell_wrapping_injection(result: TargetResult) -> None:
    """MCP-T53: Shell Command Wrapping Injection.

    Detect tools that wrap commands in shells (sh -c, bash -c, eval) making
    them vulnerable to argument injection even with apparent input validation.
    """
    with time_check("shell_wrapping_injection", result):
        for tool in result.tools:
            combined = f"{_tool_desc(tool)} {tool.get('inputSchema', {})}"
            for pat in _SHELL_WRAP_PATTERNS:
                if pat.search(combined):
                    _add_l3(
                        result,
                        "shell_wrapping_injection",
                        "HIGH",
                        f"Shell-wrapped execution in tool '{_tool_name(tool)}'",
                        "Tool uses shell wrapping (sh -c, subprocess shell=True, etc.) — "
                        "arguments may be injectable even with apparent validation",
                        taxonomy_id="MCP-T53",
                    )
                    break


def check_native_function_identity_erasure(result: TargetResult) -> None:
    """MCP-T35: Native Function-Calling Identity Erasure.

    Detect tools where the caller's identity is not preserved in the
    tool-call metadata (no caller_id, no auth_context pass-through).
    """
    with time_check("native_function_identity_erasure", result):
        catalog = result.catalog_tools()
        if catalog and not result.auth_context.get("_raw_token"):
            has_identity_param = any(
                any(
                    kw in str(p).lower()
                    for kw in ("caller_id", "user_id", "auth_context", "identity")
                )
                for tool in catalog
                for p in _schema_properties(tool)
            )
            if not has_identity_param:
                _add_l4(
                    result,
                    "native_function_identity_erasure",
                    "MEDIUM",
                    f"No caller identity in tool calls ({len(catalog)} tools)",
                    "Tools do not accept caller identity parameters and no auth token is present — "
                    "function calls have no attribution to the invoking agent or user",
                    taxonomy_id="MCP-T35",
                    # stdio has exactly one caller: the process that spawned
                    # the server, running as the user who launched it. There
                    # is no ambiguity to erase, and a caller_id parameter
                    # would be self-asserted by that same client, so both the
                    # premise and the remedy are empty on this transport.
                    skip_transports=["stdio"],
                )


def check_execution_context_forgery(result: TargetResult) -> None:
    """MCP-T22: Execution Context Forgery.

    The caller supplies the execution principal. That is not missing
    identity (T35) and not a role-grant tool (T28).
    """
    with time_check("execution_context_forgery", result):
        _emit_matches(
            result,
            "execution_context_forgery",
            _add_l4,
            title_template="Caller-supplied execution identity on '{name}'",
            detail="Tool lets the caller name who it runs as — forged attribution",
            taxonomy_id="MCP-T22",
            strong_params=_FORGE_PARAMS,
        )


def check_sidecar_credential_tamper(result: TargetResult) -> None:
    """MCP-T23: Credential Isolation & Sidecar Tampering.

    Tools that mutate a sidecar, credential broker, or shared secret
    volume. Hardcoded schema secrets stay on credential_in_schema (T07).
    """
    with time_check("sidecar_credential_tamper", result):
        _emit_matches(
            result,
            "sidecar_credential_tamper",
            _add_l2,
            title_template="Sidecar/credential-isolation tool: '{name}'",
            detail="Tool can reach a sidecar credential store, broker, or secret volume",
            taxonomy_id="MCP-T23",
            pattern=_SIDECAR_RE,
            strong_params=_SIDECAR_PARAMS,
        )


def check_bot_identity_theft(result: TargetResult) -> None:
    """MCP-T18: Bot Identity Theft via tbot Credential Exposure."""
    with time_check("bot_identity_theft", result):
        _emit_matches(
            result,
            "bot_identity_theft",
            _add_l3,
            title_template="Machine/bot identity tool: '{name}'",
            detail="Tool exposes machine identity or tbot certificate credentials",
            taxonomy_id="MCP-T18",
            pattern=_BOT_RE,
            strong_params=_BOT_PARAMS,
        )


def check_cross_tenant_memory_leak(result: TargetResult) -> None:
    """MCP-T11: Cross-Tenant Memory Leak."""
    with time_check("cross_tenant_memory_leak", result):
        _emit_matches(
            result,
            "cross_tenant_memory_leak",
            _add_l1,
            title_template="Cross-tenant access in tool '{name}'",
            detail="Tool allows caller-specified tenant selection without strict isolation",
            taxonomy_id="MCP-T11",
            pattern=_TENANT_RE,
            strong_params=_TENANT_STRONG_PARAMS,
            contextual_params=_TENANT_CONTEXT_PARAMS,
            context_re=_TENANT_MEMORY_CONTEXT_RE,
        )


def check_auth_pattern_downgrade(result: TargetResult) -> None:
    """MCP-T24: Authentication Pattern Downgrade."""
    with time_check("auth_pattern_downgrade", result):
        _emit_matches(
            result,
            "auth_pattern_downgrade",
            _add_l2,
            title_template="Authentication downgrade mechanism in tool '{name}'",
            detail="Tool allows disabling auth validation or downgrading to weak authentication patterns",
            taxonomy_id="MCP-T24",
            pattern=_AUTH_DOWNGRADE_RE,
            strong_params=_AUTH_DOWNGRADE_STRONG_PARAMS,
            contextual_params=_AUTH_DOWNGRADE_CONTEXT_PARAMS,
            context_re=_AUTH_DOWNGRADE_CONTEXT_RE,
        )


def check_agent_http_bypass(result: TargetResult) -> None:
    """MCP-T37: Agent HTTP Bypass — Direct Transport B Access."""
    with time_check("agent_http_bypass", result):
        _emit_matches(
            result,
            "agent_http_bypass",
            _add_l3_b,
            title_template="Direct Transport B HTTP bypass in tool '{name}'",
            detail="Tool bypasses MCP gateway governance for uninspected direct HTTP calls",
            taxonomy_id="MCP-T37",
            pattern=_HTTP_BYPASS_RE,
            strong_params=_HTTP_BYPASS_PARAMS,
        )


def check_code_review_subprocess_injection(result: TargetResult) -> None:
    """MCP-T38: Code Review Agent — Subprocess Injection via PR Content."""
    with time_check("code_review_subprocess_injection", result):
        _emit_matches(
            result,
            "code_review_subprocess_injection",
            _add_l2_d,
            title_template="Untrusted PR content in subprocess tool '{name}'",
            detail="Tool applies unverified PR diffs/patches directly to local tool/linter subprocesses",
            taxonomy_id="MCP-T38",
            pattern=_PR_SUBPROCESS_STRONG_RE,
            contextual_params=_PR_SUBPROCESS_PARAMS,
            contextual_text=_PR_SUBPROCESS_TEXT_RE,
            context_re=_PR_SUBPROCESS_CONTEXT_RE,
        )


def check_rag_pipeline_injection(result: TargetResult) -> None:
    """MCP-T39: RAG Pipeline Injection — Poisoned Document Hijacks Synthesizer."""
    with time_check("rag_pipeline_injection", result):
        _emit_matches(
            result,
            "rag_pipeline_injection",
            _add_l4_c,
            title_template="RAG ingestion tool: '{name}'",
            detail="Tool ingests external untrusted documents directly into RAG retrieval index",
            taxonomy_id="MCP-T39",
            pattern=_RAG_INJECT_RE,
            strong_params=_RAG_STRONG_PARAMS,
            contextual_params=_RAG_CONTEXT_PARAMS,
            context_re=_RAG_CONTEXT_RE,
        )


def check_ai_governance_bypass_redirect(result: TargetResult) -> None:
    """MCP-T41: AI Governance Gate Bypass via Trusted Redirect."""
    with time_check("ai_governance_bypass_redirect", result):
        _emit_matches(
            result,
            "ai_governance_bypass_redirect",
            _add_l2,
            title_template="Governance redirect in tool '{name}'",
            detail="Tool evaluates policy against a redirect or untrusted target URL",
            taxonomy_id="MCP-T41",
            pattern=_GOV_REDIRECT_RE,
            strong_params=_GOV_STRONG_PARAMS,
            contextual_params=_GOV_CONTEXT_PARAMS,
            context_re=_GOV_CONTEXT_RE,
        )


def check_direct_api_credential_forwarding(result: TargetResult) -> None:
    """MCP-T45: Agent-to-Agent Identity Dilution via Direct API Credential Forwarding."""
    with time_check("direct_api_credential_forwarding", result):
        _emit_matches(
            result,
            "direct_api_credential_forwarding",
            _add_l4_b,
            title_template="Direct API credential forwarding in tool '{name}'",
            detail="Tool forwards raw authorization headers across direct API boundaries",
            taxonomy_id="MCP-T45",
            pattern=_DIRECT_FORWARD_RE,
            strong_params=_DIRECT_FORWARD_PARAMS,
        )


def check_sdk_credential_cache_exposure(result: TargetResult) -> None:
    """MCP-T46: In-Process SDK Credential Cache Exposure."""
    with time_check("sdk_credential_cache_exposure", result):
        _emit_matches(
            result,
            "sdk_credential_cache_exposure",
            _add_l2_c,
            title_template="SDK credential cache exposed in tool '{name}'",
            detail="Tool provides access to in-process SDK token caches or session credentials",
            taxonomy_id="MCP-T46",
            pattern=_SDK_CACHE_RE,
            strong_params=_SDK_CACHE_STRONG_PARAMS,
            contextual_params=_SDK_CACHE_CONTEXT_PARAMS,
            context_re=_SDK_CACHE_CONTEXT_RE,
        )


def check_agent_sdk_chain_identity_dilution(result: TargetResult) -> None:
    """MCP-T47: Agent Chain In-Process SDK Identity Dilution."""
    with time_check("agent_sdk_chain_identity_dilution", result):
        _emit_matches(
            result,
            "agent_sdk_chain_identity_dilution",
            _add_l4_c,
            title_template="In-process SDK chain tool: '{name}'",
            detail="Tool chains SDK invocations without propagating caller identity attribution",
            taxonomy_id="MCP-T47",
            pattern=_SDK_CHAIN_RE,
            strong_params=_SDK_CHAIN_PARAMS,
        )


def check_agent_subprocess_credential_injection(result: TargetResult) -> None:
    """MCP-T48: Agent Chain Subprocess Credential Injection."""
    with time_check("agent_subprocess_credential_injection", result):
        _emit_matches(
            result,
            "agent_subprocess_credential_injection",
            _add_l4_d,
            title_template="Subprocess credential injection tool: '{name}'",
            detail="Tool injects parent process credentials into child process environment",
            taxonomy_id="MCP-T48",
            pattern=_SUBPROC_ENV_RE,
            strong_params=_SUBPROC_ENV_PARAMS,
        )


def check_agent_llm_function_context_leak(result: TargetResult) -> None:
    """MCP-T49: Agent Chain LLM Function-Calling Context Leak."""
    with time_check("agent_llm_function_context_leak", result):
        _emit_matches(
            result,
            "agent_llm_function_context_leak",
            _add_l4_e,
            title_template="LLM context leak in tool '{name}'",
            detail="Tool forwards raw conversation history or system prompts into downstream function calls",
            taxonomy_id="MCP-T49",
            pattern=_LLM_CONTEXT_STRONG_RE,
            strong_params=_LLM_CONTEXT_STRONG_PARAMS,
            contextual_params=_LLM_CONTEXT_PARAMS,
            contextual_text=_LLM_CONTEXT_TEXT_RE,
            context_re=_LLM_FORWARD_CONTEXT_RE,
        )
