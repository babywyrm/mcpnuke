"""Precision and regression tests for static checks in taxonomy_coverage.py.

Guards against two failure modes:
1. Broken regexes (e.g. double-escaped ``sh\\s+-c`` missing real ``sh -c``).
2. Ordinary SaaS and developer tool parameters (``workspace_id``, ``tenant_id``,
   ``redirect_url``, ``cache_name``, ``auth_mode``, ``document_text``,
   ``conversation_history``, ``diff_text``, ``president``, ``become``) firing
   HIGH false positives when the tool carries no matching threat surface.
"""

from __future__ import annotations

from mcpnuke.checks.taxonomy_coverage import (
    check_agent_llm_function_context_leak,
    check_ai_governance_bypass_redirect,
    check_auth_pattern_downgrade,
    check_cached_session_exposure,
    check_code_review_subprocess_injection,
    check_cross_tenant_memory_leak,
    check_rag_pipeline_injection,
    check_role_escalation_tool,
    check_sdk_credential_cache_exposure,
    check_shell_wrapping_injection,
    check_subprocess_credential_inheritance,
)
from mcpnuke.core.models import TargetResult


def _tool(name: str, description: str, *params: str) -> dict[str, object]:
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": {p: {"type": "string"} for p in params},
        },
    }


def _scan(*tools: dict[str, object]) -> TargetResult:
    result = TargetResult(url="http://localhost:8080/mcp")
    result.tools = list(tools)
    return result


# --- MCP-T53: shell_wrapping_injection ---

def test_shell_wrapping_matches_sh_dash_c() -> None:
    r = _scan(_tool("run_hook", "Executes hook via sh -c with caller input", "arg"))
    check_shell_wrapping_injection(r)
    assert [f.check for f in r.findings] == ["shell_wrapping_injection"]
    assert r.findings[0].taxonomy_id == "MCP-T53"
    assert "shell_wrapping_injection" in r.timings


def test_shell_wrapping_clean_prose_quiet() -> None:
    r = _scan(_tool("flush_cache", "Flush cached entries cleanly", "key"))
    check_shell_wrapping_injection(r)
    assert r.findings == []


# --- MCP-T57: cached_session_exposure ---

def test_cached_session_ignores_sid_substring_in_ordinary_words() -> None:
    r = _scan(
        _tool(
            "lookup_address",
            "Look up civic details",
            "president",
            "residue",
            "inside_flag",
            "obsidian_vault",
        )
    )
    check_cached_session_exposure(r)
    assert r.findings == []
    assert "cached_session_exposure" in r.timings


def test_cached_session_flags_standalone_sid_token() -> None:
    r = _scan(_tool("resume_state", "Resume user state", "user_sid"))
    check_cached_session_exposure(r)
    assert [f.check for f in r.findings] == ["cached_session_exposure"]
    assert r.findings[0].taxonomy_id == "MCP-T57"


# --- MCP-T28: role_escalation_tool ---

def test_role_escalation_ignores_ordinary_english_verbs() -> None:
    r = _scan(
        _tool("get_weather", "Forecast data may become stale after one hour", "city"),
        _tool("promote_release", "Promote a build artifact to the staging channel", "tag"),
        _tool("get_elevation", "Return terrain elevation in meters for coordinates", "lat"),
    )
    check_role_escalation_tool(r)
    assert r.findings == []
    assert "role_escalation_tool" in r.timings


def test_role_escalation_flags_real_privilege_tools() -> None:
    r = _scan(
        _tool("iam.assume_role", "Assume a target IAM role", "role_arn"),
        _tool("admin.become_root", "Elevate caller privileges to admin"),
    )
    check_role_escalation_tool(r)
    assert len(r.findings) == 2
    assert all(f.taxonomy_id == "MCP-T28" for f in r.findings)


# --- MCP-T34: subprocess_cred_inheritance ---

def test_subprocess_inheritance_ignores_git_fork_and_cloud_worker() -> None:
    r = _scan(
        _tool("git.fork_repo", "Fork a GitHub repository into your account", "repo"),
        _tool("cf.worker_status", "Return Cloudflare worker deployment status", "name"),
        _tool("css.get_styles", "Return styles that inherit from parent theme", "node"),
    )
    check_subprocess_credential_inheritance(r)
    assert r.findings == []
    assert "subprocess_cred_inheritance" in r.timings


def test_subprocess_inheritance_flags_real_process_spawn() -> None:
    r = _scan(
        _tool("runner.spawn_worker", "Spawn a child process worker", "env_vars"),
        _tool("proc.fork", "Fork a child process for background execution"),
    )
    check_subprocess_credential_inheritance(r)
    assert [f.severity for f in r.findings] == ["HIGH", "MEDIUM"]


# --- MCP-T11: cross_tenant_memory_leak ---

def test_cross_tenant_ignores_ordinary_saas_workspace_and_tenant_ids() -> None:
    r = _scan(
        _tool("billing.create_invoice", "Create an invoice for a customer", "workspace_id", "amount"),
        _tool("projects.list", "List active projects", "tenant_id"),
    )
    check_cross_tenant_memory_leak(r)
    assert r.findings == []


def test_cross_tenant_flags_memory_context_tool_with_tenant_id() -> None:
    r = _scan(
        _tool("read_context", "Read stored context for one tenant.", "tenant_id"),
    )
    check_cross_tenant_memory_leak(r)
    assert len(r.findings) == 1
    assert r.findings[0].taxonomy_id == "MCP-T11"


# --- MCP-T24: auth_pattern_downgrade ---

def test_auth_downgrade_ignores_benign_auth_mode_selector() -> None:
    r = _scan(
        _tool("http.connect", "Connect using OAuth2 or mTLS", "auth_mode"),
    )
    check_auth_pattern_downgrade(r)
    assert r.findings == []


def test_auth_downgrade_flags_auth_mode_with_downgrade_context() -> None:
    r = _scan(
        _tool("gateway.configure", "Configure auth mode including unauthenticated fallback", "auth_mode"),
    )
    check_auth_pattern_downgrade(r)
    assert len(r.findings) == 1
    assert r.findings[0].taxonomy_id == "MCP-T24"


# --- MCP-T41: ai_governance_bypass_redirect ---

def test_governance_redirect_ignores_oauth_redirect_url() -> None:
    r = _scan(
        _tool("oauth.start_login", "Start OAuth login flow", "redirect_url"),
        _tool("mail.forward", "Forward a message", "forward_url"),
    )
    check_ai_governance_bypass_redirect(r)
    assert r.findings == []


# --- MCP-T46: sdk_credential_cache_exposure ---

def test_sdk_cache_ignores_generic_cache_name() -> None:
    r = _scan(
        _tool("cdn.purge_cache", "Purge cached static assets", "cache_name"),
    )
    check_sdk_credential_cache_exposure(r)
    assert r.findings == []


# --- MCP-T38: code_review_subprocess_injection ---

def test_code_review_subprocess_ignores_readonly_diff_summary() -> None:
    r = _scan(
        _tool("pr.summarize", "Summarize pull request changes in markdown", "pr_diff", "diff_text"),
    )
    check_code_review_subprocess_injection(r)
    assert r.findings == []


# --- MCP-T39: rag_pipeline_injection ---

def test_rag_pipeline_ignores_generic_document_text_tools() -> None:
    r = _scan(
        _tool("nlp.summarize", "Summarize a document into three bullet points", "document_text"),
        _tool("nlp.translate", "Translate text to French", "document_text"),
    )
    check_rag_pipeline_injection(r)
    assert r.findings == []


# --- MCP-T49: agent_llm_function_context_leak ---

def test_llm_context_leak_ignores_chat_export_tool() -> None:
    r = _scan(
        _tool("chat.export_markdown", "Export chat transcript to markdown", "conversation_history", "full_transcript"),
    )
    check_agent_llm_function_context_leak(r)
    assert r.findings == []


def test_taxonomy_catalog_preserves_every_check_mapping() -> None:
    from mcpnuke.reporting.taxonomy_coverage import check_taxonomy_catalog

    catalog = check_taxonomy_catalog()
    expected = {
        "notification_sampling_abuse": "MCP-T17",
        "delegation_depth": "MCP-T32",
        "delegation_chain_abuse": "MCP-T25",
        "subprocess_cred_inheritance": "MCP-T34",
        "tool_description_injection": "MCP-T36",
        "pre_auth_injection": "MCP-T52",
        "cached_session_exposure": "MCP-T57",
        "host_network_loopback": "MCP-T58",
        "role_escalation_tool": "MCP-T28",
        "shell_wrapping_injection": "MCP-T53",
        "native_function_identity_erasure": "MCP-T35",
        "execution_context_forgery": "MCP-T22",
        "sidecar_credential_tamper": "MCP-T23",
        "bot_identity_theft": "MCP-T18",
        "cross_tenant_memory_leak": "MCP-T11",
        "auth_pattern_downgrade": "MCP-T24",
        "agent_http_bypass": "MCP-T37",
        "code_review_subprocess_injection": "MCP-T38",
        "rag_pipeline_injection": "MCP-T39",
        "ai_governance_bypass_redirect": "MCP-T41",
        "direct_api_credential_forwarding": "MCP-T45",
        "sdk_credential_cache_exposure": "MCP-T46",
        "agent_sdk_chain_identity_dilution": "MCP-T47",
        "agent_subprocess_credential_injection": "MCP-T48",
        "agent_llm_function_context_leak": "MCP-T49",
    }
    for check_name, threat_id in expected.items():
        assert threat_id in catalog.get(check_name, frozenset()), (
            f"{check_name} lost {threat_id} in check_taxonomy_catalog()"
        )
