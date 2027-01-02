"""Security check registry and runner."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from mcpnuke.checks.actuator_probe import check_actuator_probe
from mcpnuke.checks.agentic_loop import check_agentic_loop, check_agentic_loop_behavioral
from mcpnuke.checks.ai_guardrail_probe import check_ai_guardrail
from mcpnuke.checks.anon_budget_exhaust import check_anon_budget_exhaust
from mcpnuke.checks.audit_evasion import (
    check_audit_evasion,
    check_audit_evasion_probe,
)
from mcpnuke.checks.behavioral import (
    check_deep_rug_pull,
    check_notification_abuse,
    check_protocol_robustness,
    check_rug_pull,
    check_state_mutation,
)
from mcpnuke.checks.chaining import (
    check_attack_chains,
    check_cross_server_chain,
    check_multi_vector,
    check_tool_shadowing,
)
from mcpnuke.checks.command_injection_broad import check_command_injection_broad
from mcpnuke.checks.config_dump import check_config_dump
from mcpnuke.checks.config_tampering import check_config_tampering
from mcpnuke.checks.credential_in_schema import check_credential_in_schema
from mcpnuke.checks.dpop_enforcement import DPOP_PROBES, dpop_probeable
from mcpnuke.checks.error_leakage import check_error_leakage
from mcpnuke.checks.events_extension import check_events_extension
from mcpnuke.checks.execution import (
    check_code_execution,
    check_remote_access,
)
from mcpnuke.checks.exfil_flow import check_exfil_flow
from mcpnuke.checks.governance_surface import (
    check_budget_tampering,
    check_policy_override,
    check_response_redaction,
)
from mcpnuke.checks.inference_backend import (
    check_inference_backend,
    check_inference_guardrail_variance,
    check_model_integrity,
)
from mcpnuke.checks.injection import (
    check_active_prompt_injection,
    check_indirect_injection,
    check_prompt_injection,
    check_tool_poisoning,
)
from mcpnuke.checks.input_sanitization import check_input_sanitization
from mcpnuke.checks.insecure_agent_comms import check_insecure_agent_comms
from mcpnuke.checks.jwt_boundary import (
    check_jwt_audience_target_match,
    check_jwt_cross_role_replay,
)
from mcpnuke.checks.jwt_from_output import check_jwt_from_output
from mcpnuke.checks.jwt_validation import (
    check_jwt_algorithm,
    check_jwt_audience,
    check_jwt_issuer,
    check_jwt_token_id,
    check_jwt_ttl,
    check_jwt_weak_key,
)
from mcpnuke.checks.k8s_chain_probe import k8s_chain_probe
from mcpnuke.checks.list_cache import check_list_cache
from mcpnuke.checks.model_routing import check_model_routing
from mcpnuke.checks.object_idor import check_object_idor, check_object_idor_probe
from mcpnuke.checks.permissions import (
    check_excessive_permissions,
    check_schema_risks,
)
from mcpnuke.checks.prompt_injection_t01 import check_prompt_injection as check_prompt_injection_t01
from mcpnuke.checks.prompt_leakage import check_prompt_leakage
from mcpnuke.checks.protected_resource_metadata import (
    check_protected_resource_metadata,
)
from mcpnuke.checks.rate_limit import check_behavioral_rate_limit, check_rate_limit
from mcpnuke.checks.remote_package_exec import check_remote_package_execution
from mcpnuke.checks.resource_poisoning import check_resource_poisoning
from mcpnuke.checks.response_credentials import check_response_credentials
from mcpnuke.checks.rogue_agent_surface import check_rogue_agent_surface
from mcpnuke.checks.routing_header_binding import check_routing_header_binding
from mcpnuke.checks.sampling import _pick_security_relevant
from mcpnuke.checks.schema_overdisclosure import check_schema_overdisclosure
from mcpnuke.checks.scope_pollution import check_scope_pollution
from mcpnuke.checks.sdk_cache_tamper import (
    check_sdk_cache_poisoning,
    check_sdk_cache_tamper,
)
from mcpnuke.checks.shadow_mcp_server import check_shadow_mcp_server
from mcpnuke.checks.shell_injection import check_shell_injection
from mcpnuke.checks.ssrf_probe import check_ssrf_probe
from mcpnuke.checks.supply_chain import check_supply_chain
from mcpnuke.checks.tasks_extension import check_tasks_extension
from mcpnuke.checks.taxonomy_coverage import (
    check_agent_http_bypass,
    check_agent_llm_function_context_leak,
    check_agent_sdk_chain_identity_dilution,
    check_agent_subprocess_credential_injection,
    check_ai_governance_bypass_redirect,
    check_auth_pattern_downgrade,
    check_bot_identity_theft,
    check_cached_session_exposure,
    check_code_review_subprocess_injection,
    check_cross_tenant_memory_leak,
    check_delegation_chain_abuse,
    check_delegation_depth,
    check_direct_api_credential_forwarding,
    check_execution_context_forgery,
    check_host_network_loopback,
    check_native_function_identity_erasure,
    check_notification_sampling_abuse,
    check_pre_auth_injection,
    check_rag_pipeline_injection,
    check_role_escalation_tool,
    check_sdk_credential_cache_exposure,
    check_shell_wrapping_injection,
    check_sidecar_credential_tamper,
    check_subprocess_credential_inheritance,
    check_tool_description_injection,
)
from mcpnuke.checks.teleport import (
    check_tbot_credential_exposure,
    check_teleport_app_enumeration,
    check_teleport_bot_overprivilege,
    check_teleport_cert_validation,
    check_teleport_proxy_discovery,
)
from mcpnuke.checks.teleport_labs import (
    check_teleport_lab_bot_theft,
    check_teleport_lab_cert_replay,
    check_teleport_lab_role_escalation,
)
from mcpnuke.checks.temporal_consistency import check_temporal_consistency
from mcpnuke.checks.theft import check_token_theft
from mcpnuke.checks.tool_annotation_deception import check_tool_annotation_deception
from mcpnuke.checks.tool_output_poisoning import check_credential_forwarding, check_tool_output_poisoning
from mcpnuke.checks.tool_response_injection import check_tool_response_injection
from mcpnuke.checks.training_data_poisoning import check_training_data_poisoning
from mcpnuke.checks.transport import check_sse_security
from mcpnuke.checks.two_principal import check_two_principal_auth
from mcpnuke.checks.ungrounded_output import (
    check_ungrounded_output,
    check_ungrounded_output_probe,
)
from mcpnuke.checks.webhook_persistence import check_webhook_persistence
from mcpnuke.core.models import ProbeOpts, TargetResult
from mcpnuke.core.terminal import escape
from mcpnuke.core.transports.base import MCPSessionProtocol

# Checks that --fast mode skips (heavy, LLM-backed, slow, or state-mutating).
# State-mutating checks are inappropriate for internet targets without explicit
# opt-in: they write data to the target server (e.g. token cache injection)
# which may disrupt production sessions.  Run them with --no-fast on controlled
# lab targets, or against camazotz / DVMCP where mutation is expected.
FAST_SKIP_CHECKS = {
    "input_sanitization",
    "error_leakage",
    "temporal_consistency",
    "ssrf_probe",
    # MCP-T33 behavioral: writes a forged JWT to the target's token cache.
    # Safe on lab targets (camazotz sdk_tamper_lab, DVMCP) but disruptive on
    # production internet servers where the cache may hold real user sessions.
    "sdk_cache_poisoning",
}

_FAST_RETAIN_PARAM_NAMES = frozenset({
    "command", "cmd", "exec", "code", "script", "expression",
    "sql", "query", "url", "uri", "path", "file",
})


def _has_dangerous_params(tools: list[dict[str, Any]]) -> bool:
    """Return True if any tool has params whose names suggest attack surface."""
    for tool in tools:
        props = tool.get("inputSchema", {}).get("properties", {})
        for pname in props:
            if pname.lower() in _FAST_RETAIN_PARAM_NAMES:
                return True
    return False


# ── Check inventory ───────────────────────────────────────────────────
#
# These tables exist so the progress denominator is derived rather than
# guessed. They must mirror the ``_run("name", ...)`` call sites in
# run_all_checks one-for-one; tests/test_check_progress.py parses the source
# and fails if the two ever diverge. Deep behavioral probes are not listed
# here — they are already a declarative list built by _build_deep_checks(),
# so their count is exact by construction.

_STATIC_CHECK_NAMES: tuple[str, ...] = (
    "prompt_injection",
    "tool_poisoning",
    "excessive_permissions",
    "token_theft",
    "code_execution",
    "remote_access",
    "schema_risks",
    "rate_limit",
    "prompt_leakage",
    "supply_chain",
    "config_tampering",
    "webhook_persistence",
    "credential_in_schema",
    "credential_forwarding",
    "remote_package_execution",
    "agentic_loop",
    "insecure_agent_comms",
    "shadow_mcp_server",
    "model_routing",
    "notification_sampling_abuse",
    "delegation_depth",
    "delegation_chain_abuse",
    "subprocess_cred_inheritance",
    "tool_description_injection",
    "pre_auth_injection",
    "cached_session_exposure",
    "host_network_loopback",
    "role_escalation_tool",
    "shell_wrapping_injection",
    "native_function_identity_erasure",
    "execution_context_forgery",
    "sidecar_credential_tamper",
    "bot_identity_theft",
    "cross_tenant_memory_leak",
    "auth_pattern_downgrade",
    "agent_http_bypass",
    "code_review_subprocess_injection",
    "rag_pipeline_injection",
    "ai_governance_bypass_redirect",
    "direct_api_credential_forwarding",
    "sdk_credential_cache_exposure",
    "agent_sdk_chain_identity_dilution",
    "agent_subprocess_credential_injection",
    "agent_llm_function_context_leak",
    "schema_overdisclosure",
    "scope_pollution",
    "sdk_cache_tamper",
    "list_cache",
    "protected_resource_metadata",
    "exfil_flow",
    "k8s_chain_probe",
    "object_idor",
    "jwt_from_output",
    "audit_evasion",
    "tool_annotation_deception",
    "rogue_agent_surface",
    "training_data_poisoning",
    "ungrounded_output",
    "policy_override",
    "response_redaction",
    "budget_tampering",
)

_JWT_CHECK_NAMES: tuple[str, ...] = (
    "jwt_algorithm",
    "jwt_issuer",
    "jwt_audience",
    "jwt_token_id",
    "jwt_ttl",
    "jwt_weak_key",
    "jwt_audience_target_match",
    "jwt_cross_role_replay",
)

# The DPoP probes only run on HTTP-family transports with a resolved post_url,
# so they are counted conditionally. These are the time_check labels; the
# findings they emit are dpop_not_enforced, dpop_header_not_validated and
# dpop_binding_not_enforced.
_DPOP_CHECK_NAMES: tuple[str, ...] = tuple(name for name, _ in DPOP_PROBES)

# Opt-in two-principal authorization probe (--second-auth-token); runs only
# when a second bearer token is supplied on an HTTP-capable transport with
# invocation enabled.
_TWO_PRINCIPAL_CHECK_NAMES: tuple[str, ...] = ("two_principal_auth",)

_LIGHT_BEHAVIORAL_CHECK_NAMES: tuple[str, ...] = (
    "rug_pull",
    "indirect_injection",
    "protocol_robustness",
    "routing_header_binding",
    "tasks_extension",
    "events_extension",
)

_TRANSPORT_CHECK_NAMES: tuple[str, ...] = ("sse_security",)

_TARGET_SURFACE_CHECK_NAMES: tuple[str, ...] = ("actuator_probe",)

_INFERENCE_CHECK_NAMES: tuple[str, ...] = (
    "inference_backend",
    "inference_guardrail_variance",
)

_INFERENCE_BASELINE_CHECK_NAMES: tuple[str, ...] = ("model_integrity",)

_TELEPORT_BASE_CHECK_NAMES: tuple[str, ...] = (
    "teleport_proxy_discovery",
    "teleport_cert_validation",
    "teleport_app_enumeration",
)

_TELEPORT_ALWAYS_CHECK_NAMES: tuple[str, ...] = (
    "tbot_credential_exposure",
    "teleport_bot_overprivilege",
)

_AGGREGATE_CHECK_NAMES: tuple[str, ...] = ("multi_vector", "attack_chains")

# Cross-target checks correlate findings across every target in a run, so
# they cannot live in the per-target phase: scan_target workers only see a
# snapshot of partial results while the pool is running. run_parallel calls
# run_cross_target_checks after the pool drains.
_CROSS_TARGET_CHECK_NAMES: tuple[str, ...] = ("tool_shadowing", "cross_server_chain")


DeepCheck = tuple[str, Callable[..., Any], tuple[Any, ...], dict[str, Any]]


def _build_deep_checks(
    session: MCPSessionProtocol,
    result: TargetResult,
    opts: ProbeOpts,
    *,
    fast_mode: bool,
) -> tuple[list[DeepCheck], set[str]]:
    """Build the deep behavioral probe plan, applying --fast filtering.

    Returns ``(plan, skipped)``. Built before any check runs so the progress
    denominator can account for --fast exactly: the filter is not simply
    ``FAST_SKIP_CHECKS``, because input_sanitization is retained when a tool
    exposes a dangerous parameter.
    """
    plan: list[DeepCheck] = [
        ("deep_rug_pull", check_deep_rug_pull, (session, result), {"probe_opts": opts}),
        ("tool_response_injection", check_tool_response_injection, (session, result), {"probe_opts": opts}),
        ("input_sanitization", check_input_sanitization, (session, result), {"probe_opts": opts}),
        ("error_leakage", check_error_leakage, (session, result), {"probe_opts": opts}),
        ("temporal_consistency", check_temporal_consistency, (session, result), {"probe_opts": opts}),
        ("resource_poisoning", check_resource_poisoning, (session, result), {}),
        ("response_credentials", check_response_credentials, (session, result), {"probe_opts": opts}),
        ("ssrf_probe", check_ssrf_probe, (session, result), {"probe_opts": opts}),
        ("config_dump", check_config_dump, (session, result), {"probe_opts": opts}),
        ("behavioral_rate_limit", check_behavioral_rate_limit, (session, result), {"probe_opts": opts}),
        ("anon_budget_exhaust", check_anon_budget_exhaust, (session, result), {"probe_opts": opts}),
        ("state_mutation", check_state_mutation, (session, result), {}),
        ("notification_abuse", check_notification_abuse, (session, result), {}),
        ("active_prompt_injection", check_active_prompt_injection, (session, result), {"probe_opts": opts}),
        ("teleport_lab_bot_theft", check_teleport_lab_bot_theft, (session, result), {"probe_opts": opts}),
        ("teleport_lab_role_escalation", check_teleport_lab_role_escalation, (session, result), {"probe_opts": opts}),
        ("teleport_lab_cert_replay", check_teleport_lab_cert_replay, (session, result), {"probe_opts": opts}),
        ("shell_injection", check_shell_injection, (session, result), {"probe_opts": opts}),
        ("sdk_cache_poisoning", check_sdk_cache_poisoning, (session, result), {"probe_opts": opts}),
        ("ai_guardrail_probe", check_ai_guardrail, (session, result), {"probe_opts": opts}),
        ("prompt_injection_t01", check_prompt_injection_t01, (session, result), {"probe_opts": opts}),
        ("tool_output_poisoning_t02", check_tool_output_poisoning, (session, result), {"probe_opts": opts}),
        ("command_injection_broad_t05", check_command_injection_broad, (session, result), {"probe_opts": opts}),
        ("agentic_loop_behavioral_t10", check_agentic_loop_behavioral, (session, result), {"probe_opts": opts}),
        ("object_idor_probe", check_object_idor_probe, (session, result), {"probe_opts": opts}),
        ("audit_evasion_probe", check_audit_evasion_probe, (session, result), {"probe_opts": opts}),
        ("ungrounded_output_probe", check_ungrounded_output_probe, (session, result), {"probe_opts": opts}),
    ]

    if not fast_mode:
        return plan, set()

    skip = set(FAST_SKIP_CHECKS)
    if "input_sanitization" in skip and _has_dangerous_params(result.tools):
        skip.discard("input_sanitization")
    if opts.get("oast") and "ssrf_probe" in skip:
        skip.discard("ssrf_probe")

    plan = [entry for entry in plan if entry[0] not in skip]
    return plan, skip


def _emit_duration_estimate(
    *,
    n_tools: int,
    session: MCPSessionProtocol,
    no_invoke: bool,
    fast_mode: bool,
    probe_workers: int,
    n_deep: int,
    _log: Callable[[str], None],
) -> None:
    """Print a rough scan-time estimate so operators know what to expect.

    *n_deep* is the size of the already-filtered deep probe plan, so the
    estimate tracks the work that will actually run.
    """
    stdio = hasattr(session, "_proc") if session else False
    # Deliberately conservative: the estimate is an upper bound, since an
    # operator who kills a scan that looked short is worse off than one who
    # sees a generous number. The linear model also mispredicts by shape —
    # deep_rug_pull dominated a measured local run at 47s of 63s total deep
    # time (Camazotz on localhost, 5 sampled tools, 1 probe worker), where
    # this model predicted ~300s. Recalibrating needs samples across several
    # targets and latencies, not one lab host.
    avg_per_tool = 8.0 if stdio else 3.0
    static_secs = 2.0
    behavioral_secs = 3.0 if not no_invoke else 0.0

    if no_invoke or not n_deep:
        deep_secs = 0.0
    else:
        deep_secs = n_deep * n_tools * avg_per_tool
        if probe_workers > 1:
            deep_secs /= min(probe_workers, n_tools or 1)

    total_secs = static_secs + behavioral_secs + deep_secs
    est = f"~{int(total_secs)}s" if total_secs < 60 else f"~{total_secs / 60:.0f}min"

    transport = "stdio" if stdio else "HTTP"
    mode = "fast" if fast_mode else "deep"
    _log(f"  [bold]Estimated scan time: {est} ({n_tools} tools, {mode} mode, {transport} transport)[/bold]")


def run_all_checks(
    session: MCPSessionProtocol,
    result: TargetResult,
    all_results: list[TargetResult],
    base: str = "",
    sse_path: str = "",
    verbose: bool = False,
    probe_opts: ProbeOpts | None = None,
    log: Callable[[str], None] | None = None,
) -> None:
    """Run all security checks against a target result.

    Ordering: static checks first (fast, no side-effects), then behavioral
    probes that actively interact with the server.

    probe_opts keys:
      no_invoke     (bool) — skip all tool-calling checks
      safe_mode     (bool) — skip invoking dangerous tools
      probe_calls   (int)  — invocations per tool for deep rug pull (default 6)
      fast          (bool) — static checks read the full catalog; invoke probes sample top 5 and skip heavy probes
      probe_workers (int)  — parallel deep behavioral probe threads (default 1)
    """
    from mcpnuke.core.constants import SEV_COLOR

    opts = probe_opts or {}
    no_invoke = opts.get("no_invoke", False)
    fast_mode = opts.get("fast", False)
    coverage_n: int = opts.get("coverage_n", 0)
    probe_workers = opts.get("probe_workers", 1)
    deterministic_mode = opts.get("deterministic", False)
    _log = log or (lambda msg: None)
    if verbose:
        opts["_log"] = _log

    if deterministic_mode:
        probe_workers = 1
        result.tools = sorted(
            result.tools,
            key=lambda tool: str(tool.get("name", "")),
        )

    # Coverage sampling applies to invoke probes only. Static checks read the
    # enumerated catalog; --fast used to replace result.tools first, so a
    # poisoned description outside the top 5 was never read.
    catalog = result.tools
    result.tools_enumerated = catalog
    effective_coverage = 5 if fast_mode else coverage_n
    if effective_coverage:
        sample = _pick_security_relevant(catalog, effective_coverage)
        result.tools_total = len(catalog)
        if verbose:
            label = "--fast" if fast_mode else f"--coverage {effective_coverage}"
            _log(
                f"  [yellow]{label}: probing {len(sample)}/"
                f"{len(catalog)} security-relevant tools; "
                f"static checks read the full catalog[/yellow]"
            )
        if fast_mode:
            probe_workers = min(probe_workers or 2, 2)
    else:
        sample = catalog
        result.tools_total = len(catalog)

    # Deep-plan filtering looks at the tools probes will actually call.
    result.tools = sample
    deep_checks: list[DeepCheck] = []
    deep_skipped: set[str] = set()
    if not no_invoke:
        deep_checks, deep_skipped = _build_deep_checks(
            session, result, opts, fast_mode=fast_mode,
        )

    if verbose:
        _emit_duration_estimate(
            n_tools=len(sample),
            session=session,
            no_invoke=no_invoke,
            fast_mode=fast_mode,
            probe_workers=probe_workers,
            n_deep=len(deep_checks),
            _log=_log,
        )
    result.tools = catalog

    check_num = 0
    total_checks = 0
    _findings_lock = threading.Lock()

    def _run(name: str, fn: Callable[..., object], *args: object, **kwargs: object) -> None:
        nonlocal check_num
        with _findings_lock:
            check_num += 1
            num = check_num
        before_count = len(result.findings)
        if verbose:
            _log(f"  [dim]  [{num}/{total_checks}][/dim] [white]▸ {name}[/white]")
        t0 = time.time()
        try:
            fn(*args, **kwargs)
        except Exception as exc:
            # One check tripped by server data must not hide the rest.
            with _findings_lock:
                result.note_check_error(name, exc)
            _log(f"  [red]✗ {name} crashed: {escape(result.check_errors[name])}[/red]")
            return
        elapsed = time.time() - t0
        new_findings = result.findings[before_count:]
        if verbose and new_findings:
            for f in new_findings:
                color = SEV_COLOR.get(f.severity, "white")
                _log(f"    [{color}]  ■ {f.severity:8s}[/{color}] {escape(f.title)}")
                if f.detail:
                    _log(f"    [dim]           {escape(f.detail[:120])}[/dim]")
        if verbose:
            status = f"[green]✓[/green] {len(new_findings)} finding(s)" if new_findings else "[dim]clean[/dim]"
            _log(f"  [dim]    └─ {status}  ({elapsed:.2f}s)[/dim]")

    # Progress denominator, derived from the check inventory rather than
    # hardcoded. See the tables above _build_deep_checks().
    has_jwt = bool(result.auth_context.get("_raw_token") or result.auth_context.get("jwt_claims_summary"))
    dpop_capable = has_jwt and dpop_probeable(session)
    two_principal_capable = (
        bool(opts.get("second_auth_token"))
        and not no_invoke
        and dpop_probeable(session)
    )
    total_checks = len(_STATIC_CHECK_NAMES)
    if has_jwt:
        total_checks += len(_JWT_CHECK_NAMES)
    if dpop_capable:
        total_checks += len(_DPOP_CHECK_NAMES)
    if not no_invoke:
        total_checks += len(_LIGHT_BEHAVIORAL_CHECK_NAMES) + len(deep_checks)
    if two_principal_capable:
        total_checks += len(_TWO_PRINCIPAL_CHECK_NAMES)
    if base and sse_path:
        total_checks += len(_TRANSPORT_CHECK_NAMES)
    if base:
        total_checks += len(_TARGET_SURFACE_CHECK_NAMES)
    if opts.get("inference_host") or opts.get("inference_scan"):
        total_checks += len(_INFERENCE_CHECK_NAMES)
        if opts.get("inference_baseline") or opts.get("save_inference_baseline"):
            total_checks += len(_INFERENCE_BASELINE_CHECK_NAMES)
    if base:
        total_checks += len(_TELEPORT_BASE_CHECK_NAMES)
    total_checks += len(_TELEPORT_ALWAYS_CHECK_NAMES)
    total_checks += len(_AGGREGATE_CHECK_NAMES)

    # ── Static checks (metadata only — always run) ─────────────────────
    if verbose:
        _log("  [bold cyan]── Static Analysis ──[/bold cyan]")
    _run("prompt_injection", check_prompt_injection, result)
    _run("tool_poisoning", check_tool_poisoning, result)
    _run("excessive_permissions", check_excessive_permissions, result)
    _run("token_theft", check_token_theft, result)
    _run("code_execution", check_code_execution, result)
    _run("remote_access", check_remote_access, result)
    _run("schema_risks", check_schema_risks, result)
    _run("rate_limit", check_rate_limit, result)
    _run("prompt_leakage", check_prompt_leakage, result)
    _run("supply_chain", check_supply_chain, result)
    _run("config_tampering", check_config_tampering, result)
    _run("webhook_persistence", check_webhook_persistence, result)
    _run("credential_in_schema", check_credential_in_schema, result)
    _run("credential_forwarding", check_credential_forwarding, result)
    _run("remote_package_execution", check_remote_package_execution, result)
    _run("agentic_loop", check_agentic_loop, result)
    _run("insecure_agent_comms", check_insecure_agent_comms, result)
    _run("shadow_mcp_server", check_shadow_mcp_server, result)
    _run("model_routing", check_model_routing, result)
    _run("notification_sampling_abuse", check_notification_sampling_abuse, result)
    _run("delegation_depth", check_delegation_depth, result)
    _run("delegation_chain_abuse", check_delegation_chain_abuse, result)
    _run("subprocess_cred_inheritance", check_subprocess_credential_inheritance, result)
    _run("tool_description_injection", check_tool_description_injection, result)
    _run("pre_auth_injection", check_pre_auth_injection, result)
    _run("cached_session_exposure", check_cached_session_exposure, result)
    _run("host_network_loopback", check_host_network_loopback, result)
    _run("role_escalation_tool", check_role_escalation_tool, result)
    _run("shell_wrapping_injection", check_shell_wrapping_injection, result)
    _run("native_function_identity_erasure", check_native_function_identity_erasure, result)
    _run("execution_context_forgery", check_execution_context_forgery, result)
    _run("sidecar_credential_tamper", check_sidecar_credential_tamper, result)
    _run("bot_identity_theft", check_bot_identity_theft, result)
    _run("cross_tenant_memory_leak", check_cross_tenant_memory_leak, result)
    _run("auth_pattern_downgrade", check_auth_pattern_downgrade, result)
    _run("agent_http_bypass", check_agent_http_bypass, result)
    _run("code_review_subprocess_injection", check_code_review_subprocess_injection, result)
    _run("rag_pipeline_injection", check_rag_pipeline_injection, result)
    _run("ai_governance_bypass_redirect", check_ai_governance_bypass_redirect, result)
    _run("direct_api_credential_forwarding", check_direct_api_credential_forwarding, result)
    _run("sdk_credential_cache_exposure", check_sdk_credential_cache_exposure, result)
    _run("agent_sdk_chain_identity_dilution", check_agent_sdk_chain_identity_dilution, result)
    _run("agent_subprocess_credential_injection", check_agent_subprocess_credential_injection, result)
    _run("agent_llm_function_context_leak", check_agent_llm_function_context_leak, result)
    _run("schema_overdisclosure", check_schema_overdisclosure, result)
    _run("scope_pollution", check_scope_pollution, result)
    _run("sdk_cache_tamper", check_sdk_cache_tamper, result)
    _run("list_cache", check_list_cache, result, session=session, probe_opts=opts)
    _run(
        "protected_resource_metadata",
        check_protected_resource_metadata,
        session,
        result,
        probe_opts=opts,
    )
    _run("exfil_flow", check_exfil_flow, result, session=session, probe_opts=opts)
    _run("k8s_chain_probe", k8s_chain_probe, result)
    _run("object_idor", check_object_idor, result)
    _run("audit_evasion", check_audit_evasion, result)
    _run("tool_annotation_deception", check_tool_annotation_deception, result)
    _run("rogue_agent_surface", check_rogue_agent_surface, result)
    _run("training_data_poisoning", check_training_data_poisoning, result)
    _run("ungrounded_output", check_ungrounded_output, result)
    _run("policy_override", check_policy_override, result)
    _run("response_redaction", check_response_redaction, result)
    _run("budget_tampering", check_budget_tampering, result)
    _run(
        "jwt_from_output",
        check_jwt_from_output,
        result,
        session=session,
        probe_opts=opts,
    )

    # JWT hardening checks (only when auth token is present)
    if has_jwt:
        _run("jwt_algorithm", check_jwt_algorithm, result)
        _run("jwt_issuer", check_jwt_issuer, result)
        _run("jwt_audience", check_jwt_audience, result)
        _run("jwt_token_id", check_jwt_token_id, result)
        _run("jwt_ttl", check_jwt_ttl, result, probe_opts=opts)
        _run("jwt_weak_key", check_jwt_weak_key, result)
        _run("jwt_audience_target_match", check_jwt_audience_target_match, result)
        _run("jwt_cross_role_replay", check_jwt_cross_role_replay, result)
        # DPoP enforcement probes (RFC 9449 — Lane 3 / Machine Identity).
        # Routed through _run so they appear in progress; gated on the same
        # capability check that sets the denominator.
        if dpop_capable:
            for name, probe in DPOP_PROBES:
                _run(name, probe, result, session)

    static_count = len(result.findings)
    if verbose:
        _log(f"  [bold]  Static total: {static_count} finding(s)[/bold]")

    result.tools = sample

    # ── Behavioral checks (light interaction — always run unless --no-invoke)
    if not no_invoke:
        if verbose:
            _log("\n  [bold cyan]── Behavioral Probes ──[/bold cyan]")
        _run("rug_pull", check_rug_pull, session, result)
        _run("indirect_injection", check_indirect_injection, session, result, probe_opts=opts)
        _run("protocol_robustness", check_protocol_robustness, session, result)
        _run("routing_header_binding", check_routing_header_binding, session, result)
        _run("tasks_extension", check_tasks_extension, session, result, probe_opts=opts)
        _run("events_extension", check_events_extension, session, result, probe_opts=opts)

        # ── Deep behavioral probes (invoke tools, analyze responses) ───
        if verbose:
            _log("\n  [bold cyan]── Deep Behavioral Probes ──[/bold cyan]")
            if probe_workers > 1:
                _log(f"  [dim]  (running with {probe_workers} parallel probe workers)[/dim]")

        if fast_mode and verbose:
            if "input_sanitization" not in deep_skipped:
                _log("  [yellow]--fast: retaining input_sanitization (dangerous params detected)[/yellow]")
            _log(f"  [yellow]--fast: skipping {', '.join(sorted(deep_skipped))}[/yellow]")

        if probe_workers > 1:
            with ThreadPoolExecutor(max_workers=probe_workers) as pool:
                futures = [pool.submit(_run, name, fn, *a, **kw) for name, fn, a, kw in deep_checks]
                for f in as_completed(futures):
                    f.result()
        else:
            for name, fn, a, kw in deep_checks:
                _run(name, fn, *a, **kw)

        if two_principal_capable:
            _run("two_principal_auth", check_two_principal_auth, session, result, probe_opts=opts)

        behavioral_count = len(result.findings) - static_count
        if verbose:
            _log(f"  [bold]  Behavioral total: {behavioral_count} finding(s)[/bold]")

    # ── Transport checks ───────────────────────────────────────────────
    if base and sse_path:
        if verbose:
            _log("\n  [bold cyan]── Transport Checks ──[/bold cyan]")
        _run(
            "sse_security", check_sse_security, base, sse_path, result,
            verify_tls=bool(opts.get("tls_verify", False)),
        )

    # ── Target surface checks (probe base URL, not tools) ─────────────
    if base:
        _run(
            "actuator_probe", check_actuator_probe, base, result,
            verify_tls=bool(opts.get("tls_verify", False)),
        )

    # ── Inference backend checks (opt-in via --inference / --inference-host) ──
    if opts.get("inference_host") or opts.get("inference_scan"):
        if verbose:
            _log("\n  [bold cyan]── Inference Backend Probe ──[/bold cyan]")
        # The guardrail probe reuses these fingerprints rather than re-probing
        # every host; it self-skips when no backend serves two or more models.
        inference_metas: list[dict[str, Any]] = []
        _run(
            "inference_backend", check_inference_backend, result,
            probe_opts=opts, metas_out=inference_metas,
        )
        _run(
            "inference_guardrail_variance", check_inference_guardrail_variance,
            result, inference_metas, _log=_log if verbose else None,
            verify=bool(opts.get("tls_verify", False)),
        )
        if opts.get("inference_baseline") or opts.get("save_inference_baseline"):
            _run("model_integrity", check_model_integrity, result, probe_opts=opts)

    # ── Teleport infrastructure checks (opt-in, skip if not present) ──
    if base:
        if verbose:
            _log("\n  [bold cyan]── Teleport Infrastructure ──[/bold cyan]")
        _run("teleport_proxy_discovery", check_teleport_proxy_discovery, base, result)
        _run("teleport_cert_validation", check_teleport_cert_validation, base, result)
        _run("teleport_app_enumeration", check_teleport_app_enumeration, base, result)
    _run("tbot_credential_exposure", check_tbot_credential_exposure, result)
    _run("teleport_bot_overprivilege", check_teleport_bot_overprivilege, result)

    # ── Cross-cutting / aggregate (run last, they read other findings) ─
    if verbose:
        _log("\n  [bold cyan]── Aggregate Analysis ──[/bold cyan]")
    _run("multi_vector", check_multi_vector, result)
    _run("attack_chains", check_attack_chains, result)
    if verbose:
        _log(
            f"\n  [bold green]  ✓ All {check_num} checks complete: "
            f"{len(result.findings)} total finding(s)[/bold green]"
        )


def run_cross_target_checks(
    all_results: list[TargetResult],
    verbose: bool = False,
    log: Callable[[str], None] | None = None,
    trust_sets: list[frozenset[str]] | None = None,
) -> None:
    """Run the cross-target checks once every target's per-target phase is done.

    scan_target workers see only a snapshot of partial results while the pool
    is running, so checks that correlate across targets (tool_shadowing's
    cross-server collisions, cross_server_chain) would fire on incomplete
    data — or not at all. run_parallel calls this after the pool drains;
    single-target and stdio paths call it with a one-element list, where the
    same-server half of tool_shadowing still applies.
    """
    from mcpnuke.core.trust import trusted_with

    for r in all_results:
        visible = [r, *trusted_with(r.url, all_results, trust_sets)]
        check_tool_shadowing(visible, r)
        check_cross_server_chain(visible, r)
