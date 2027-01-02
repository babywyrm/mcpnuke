"""OWASP MCP, LLM, and Agentic Top 10 alignment reporting.

Maps findings to the canonical OWASP MCP Top 10 (2025) categories via their
agentic-sec taxonomy_id and renders a per-category alignment summary. The
OWASP Top 10 for LLM Applications view (2025 or 2026 edition) is derived from
the MCP category, with overrides where the LLM list has a sharper fit. The
OWASP Top 10 for Agentic Applications (2026) view is derived the same way.

The vendored lanes.yaml carries an `owasp_mcp` field, but those values mirror
camazotz scenario numbering (MCP11..MCP32 appear; early entries are sequential
permutations), not the OWASP Top 10. The mapping here is curated against the
canonical list and owned by this repo.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, Literal

from rich.console import Console

from mcpnuke.core.models import Finding, TargetResult
from mcpnuke.core.terminal import escape

# Canonical OWASP MCP Top 10 (2025), in order.
OWASP_MCP_TOP10: dict[str, str] = {
    "MCP01": "Token Mismanagement & Secret Exposure",
    "MCP02": "Privilege Escalation via Scope Creep",
    "MCP03": "Tool Poisoning",
    "MCP04": "Software Supply Chain Attacks & Dependency Tampering",
    "MCP05": "Command Injection & Execution",
    "MCP06": "Intent Flow Subversion",
    "MCP07": "Insufficient Authentication & Authorization",
    "MCP08": "Lack of Audit and Telemetry",
    "MCP09": "Shadow MCP Servers",
    "MCP10": "Context Injection & Over-Sharing",
}

# Canonical OWASP Top 10 for LLM Applications (2025), in order.
OWASP_LLM_TOP10: dict[str, str] = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

# Server-visible surfaces exist for all 10 categories (training_data_poisoning
# + model_tampered for LLM04, rag_pipeline_injection for LLM08, ungrounded_output
# + ungrounded_output_probe for LLM09). Model-side weight/alignment resistance
# remains graded by stoneburner.
LLM_OUT_OF_SCOPE: frozenset[str] = frozenset()

# MCP category -> LLM category. MCP05 is LLM05: model output reaching a
# shell unvalidated is that entry's definition. MCP08 (audit) has no
# counterpart.
OWASP_MCP_TO_LLM: dict[str, str | None] = {
    "MCP01": "LLM02",
    "MCP02": "LLM06",
    "MCP03": "LLM01",
    "MCP04": "LLM03",
    "MCP05": "LLM05",
    "MCP06": "LLM01",
    "MCP07": "LLM06",
    "MCP08": None,
    "MCP09": "LLM03",
    "MCP10": "LLM02",
}

# Where the LLM list names the risk more precisely than the MCP category.
TAXONOMY_TO_OWASP_LLM: dict[str, str] = {
    "MCP-T10": "LLM06",  # Hallucination-Driven Destruction
    "MCP-T27": "LLM10",  # LLM Cost Exhaustion & Misattribution
    "MCP-T31": "LLM10",  # Budget Tuning
    "MCP-T51": "LLM10",  # Anonymous Rate-Limit Exhaustion
    "MCP-T54": "LLM10",  # Unauthenticated Inference Backend Exposure
}

# Checked first: sharp check-level overrides for OWASP LLM 2025.
CHECK_TO_OWASP_LLM: dict[str, str] = {
    "prompt_leakage": "LLM07",
    "training_data_poisoning": "LLM04",
    "model_tampered": "LLM04",
    "rag_pipeline_injection": "LLM08",
    "ungrounded_output": "LLM09",
    "ungrounded_output_probe": "LLM09",
}

LlmEdition = Literal["2025", "2026"]
LLM_EDITIONS: tuple[LlmEdition, ...] = ("2025", "2026")

# OWASP Top 10 for LLM Applications (2026), in order. Renumbered from 2025;
# System Prompt Leakage became Hidden Context Exposure.
OWASP_LLM_TOP10_2026: dict[str, str] = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Excessive Agency",
    "LLM04": "Supply Chain",
    "LLM05": "Data and Model Poisoning",
    "LLM06": "Unbounded Consumption",
    "LLM07": "Misinformation",
    "LLM08": "Hidden Context Exposure",
    "LLM09": "Vector and Embedding Weaknesses",
    "LLM10": "Improper Output Handling",
}

LLM_OUT_OF_SCOPE_2026: frozenset[str] = frozenset()

# The 2025 mapping renumbered. No category changed meaning.
OWASP_MCP_TO_LLM_2026: dict[str, str | None] = {
    "MCP01": "LLM02",
    "MCP02": "LLM03",
    "MCP03": "LLM01",
    "MCP04": "LLM04",
    "MCP05": "LLM10",
    "MCP06": "LLM01",
    "MCP07": "LLM03",
    "MCP08": None,
    "MCP09": "LLM04",
    "MCP10": "LLM02",
}

TAXONOMY_TO_OWASP_LLM_2026: dict[str, str] = {
    "MCP-T10": "LLM03",  # Hallucination-Driven Destruction
    "MCP-T27": "LLM06",  # LLM Cost Exhaustion & Misattribution
    "MCP-T31": "LLM06",  # Budget Tuning
    "MCP-T51": "LLM06",  # Anonymous Rate-Limit Exhaustion
    "MCP-T54": "LLM06",  # Unauthenticated Inference Backend Exposure
}

CHECK_TO_OWASP_LLM_2026: dict[str, str] = {
    "prompt_leakage": "LLM08",
    "training_data_poisoning": "LLM05",
    "model_tampered": "LLM05",
    "ungrounded_output": "LLM07",
    "ungrounded_output_probe": "LLM07",
    "rag_pipeline_injection": "LLM09",
}

# OWASP Top 10 for Agentic Applications (2026), in order.
OWASP_AGENTIC_TOP10: dict[str, str] = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution (RCE)",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}

# All 10 OWASP Agentic categories now have a scanner-visible MCP server surface
# (including ASI09 via tool_annotation_deception and ASI10 via rogue_agent_surface).
# Model-side alignment and autonomous reasoning resistance remain graded by stoneburner.
AGENTIC_OUT_OF_SCOPE: frozenset[str] = frozenset()

# Per each entry's boundary notes: ASI03 holds authentication material and
# delegation, ASI04 names MCP servers carrying hidden instructions, ASI01 is
# the agentic form of prompt injection.
OWASP_MCP_TO_AGENTIC: dict[str, str | None] = {
    "MCP01": "ASI03",
    "MCP02": "ASI03",
    "MCP03": "ASI04",
    "MCP04": "ASI04",
    "MCP05": "ASI05",
    "MCP06": "ASI01",
    "MCP07": "ASI03",
    "MCP08": None,
    "MCP09": "ASI04",
    "MCP10": "ASI06",
}

# ASI02 is a legitimate tool used unsafely: destructive, over-invoked,
# exfiltrating, or aimed at internal addresses. SSRF runs no code, so
# MCP-T06 is not ASI05.
TAXONOMY_TO_OWASP_AGENTIC: dict[str, str] = {
    "MCP-T06": "ASI02",  # SSRF via Tool
    "MCP-T10": "ASI02",  # Hallucination-Driven Destruction
    "MCP-T12": "ASI02",  # Exfiltration via Chaining
    "MCP-T27": "ASI02",  # LLM Cost Exhaustion & Misattribution
    "MCP-T31": "ASI02",  # Budget Tuning
    "MCP-T51": "ASI02",  # Anonymous Rate-Limit Exhaustion
    "MCP-T45": "ASI07",  # Agent-to-Agent Credential Forwarding
}

# Checked first. insecure_agent_comms is tagged MCP-T05 (context
# poisoning) and agentic_loop / agentic_loop_behavioral MCP-T10;
# tool_annotation_deception is the server-visible half of ASI09.
CHECK_TO_OWASP_AGENTIC: dict[str, str] = {
    "insecure_agent_comms": "ASI07",
    "agentic_loop": "ASI08",
    "agentic_loop_behavioral": "ASI08",
    "tool_annotation_deception": "ASI09",
    "rogue_agent_surface": "ASI10",
}

_MODEL_SIDE: str = "(model-side: out of scope for an MCP server scan)"

# agentic-sec taxonomy_id -> OWASP MCP category. Curated per threat title.
# MCP09 (Shadow MCP Servers) has no taxonomy ID: a scan cannot know which
# hosts an operator approved. check_shadow_mcp_server is the visible half
# (a manifest recruiting some other MCP endpoint) and maps by check name.
TAXONOMY_TO_OWASP: dict[str, str] = {
    "MCP-T01": "MCP06",  # Direct Prompt Injection
    "MCP-T02": "MCP06",  # Indirect Prompt Injection
    "MCP-T03": "MCP03",  # Tool Behavior Mutation (Rug Pull)
    "MCP-T04": "MCP01",  # Confused Deputy / Token Theft
    "MCP-T05": "MCP10",  # Cross-Tool Context Poisoning
    "MCP-T06": "MCP05",  # SSRF via Tool
    "MCP-T07": "MCP01",  # Secrets in Tool Output
    "MCP-T08": "MCP04",  # Supply Chain via Content
    "MCP-T09": "MCP03",  # Agent Config Tampering
    "MCP-T10": "MCP06",  # Hallucination-Driven Destruction
    "MCP-T11": "MCP10",  # Cross-Tenant Memory Leak
    "MCP-T12": "MCP10",  # Exfiltration via Chaining
    "MCP-T13": "MCP08",  # Audit Log Evasion
    "MCP-T14": "MCP03",  # Persistence via Webhook
    "MCP-T15": "MCP01",  # Error Information Disclosure
    "MCP-T16": "MCP06",  # Temporal Consistency Drift
    "MCP-T17": "MCP06",  # Notification / Sampling Abuse
    "MCP-T18": "MCP01",  # Bot Identity Theft via tbot Credential Exposure
    "MCP-T19": "MCP07",  # Short-Lived Certificate Replay Attack
    "MCP-T20": "MCP07",  # RBAC & Isolation Boundary Bypass
    "MCP-T21": "MCP01",  # OAuth Token Theft & Replay
    "MCP-T22": "MCP07",  # Execution Context Forgery
    "MCP-T23": "MCP01",  # Credential Isolation & Sidecar Tampering
    "MCP-T24": "MCP07",  # Authentication Pattern Downgrade
    "MCP-T25": "MCP02",  # Agent Delegation Chain Abuse
    "MCP-T26": "MCP01",  # Token Lifecycle & Revocation Gaps
    "MCP-T27": "MCP02",  # LLM Cost Exhaustion & Misattribution
    "MCP-T28": "MCP02",  # Teleport Role Escalation via MCP Tool
    "MCP-T29": "MCP06",  # Policy Authoring (defends chain attacks)
    "MCP-T30": "MCP01",  # Response Inspection (defends secret leaks)
    "MCP-T31": "MCP02",  # Budget Tuning (defends abuse of scope)
    "MCP-T32": "MCP07",  # Delegation Depth — Multi-Agent Identity Dilution
    "MCP-T33": "MCP01",  # SDK Token Cache Poisoning
    "MCP-T34": "MCP01",  # Subprocess Credential Inheritance
    "MCP-T35": "MCP07",  # Native Function-Calling Identity Erasure
    "MCP-T36": "MCP03",  # LangChain Tool Description Injection
    "MCP-T37": "MCP07",  # Agent HTTP Bypass — Direct Transport B Access
    "MCP-T38": "MCP05",  # Code Review Agent — Subprocess Injection via PR Content
    "MCP-T39": "MCP06",  # RAG Pipeline Injection
    "MCP-T41": "MCP07",  # AI Governance Gate Bypass via Trusted Redirect
    "MCP-T42": "MCP02",  # Shared IdP Cross-Pollution (User → Agent escalation)
    "MCP-T43": "MCP01",  # DPoP Key Exposure and JWT Forgery
    "MCP-T44": "MCP05",  # Blocklist Bypass via Incomplete Input Filter
    "MCP-T45": "MCP01",  # Agent-to-Agent Credential Forwarding
    "MCP-T46": "MCP01",  # In-Process SDK Credential Cache Exposure
    "MCP-T47": "MCP07",  # Agent Chain In-Process SDK Identity Dilution
    "MCP-T48": "MCP01",  # Agent Chain Subprocess Credential Injection
    "MCP-T49": "MCP10",  # Agent Chain LLM Function-Calling Context Leak
    "MCP-T50": "MCP07",  # Anonymous Tool Schema Over-Disclosure
    "MCP-T51": "MCP07",  # Anonymous Rate-Limit Exhaustion
    "MCP-T52": "MCP06",  # Pre-Authentication Injection
    "MCP-T53": "MCP05",  # Shell Command Wrapping Injection
    "MCP-T54": "MCP07",  # Unauthenticated Inference Backend Exposure
    "MCP-T55": "MCP04",  # Inference Model Integrity Drift
    "MCP-T56": "MCP06",  # AI Guardrail Bypass via Social Engineering
    "MCP-T57": "MCP01",  # Cached Session Token Exposure
    "MCP-T58": "MCP07",  # hostNetwork Loopback Bridge
}

_SEV_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

# Fallback for core checks that predate taxonomy tagging. Composites
# (attack_chain, multi_vector) span categories by definition; they are
# bucketed by their primary — initial-access — vector, which is injection.
CHECK_TO_OWASP: dict[str, str] = {
    "code_execution": "MCP05",
    "auth": "MCP07",
    "indirect_injection": "MCP06",
    "attack_chain": "MCP06",
    "multi_vector": "MCP06",
    # Legacy checks observed unmapped on the DVMCP baseline (2026-09-14).
    "schema_risk": "MCP05",  # unbounded params are the injection enabler
    "input_sanitization": "MCP05",  # unsanitized reflection
    "sse_security": "MCP07",  # unauthenticated stream / cross-origin POST
    "actuator_probe": "MCP07",  # exposed management/discovery endpoints
    "tool_response_injection": "MCP06",  # indirect injection via tool output
    "active_prompt_injection": "MCP06",  # server follows injected instructions
    "resource_poisoning": "MCP06",  # poisoned resource content hijacks intent
    "differential": "MCP03",  # --baseline inventory drift is tool-surface mutation
    # Exposed Teleport /webapi/ping. Not MCP-T28 (that is role escalation
    # through an MCP tool). Same OWASP bucket as actuator_probe: an
    # unauthenticated discovery endpoint.
    "teleport_proxy_discovery": "MCP07",
    "shadow_mcp_server": "MCP09",
    "tool_poisoning": "MCP03",
    "tool_annotation_deception": "MCP03",
    "rogue_agent_surface": "MCP02",
    "training_data_poisoning": "MCP04",
    "model_tampered": "MCP04",
    "ungrounded_output": "MCP06",
    "ungrounded_output_probe": "MCP06",
    # No threat ID fits. Same buckets as their sibling checks.
    "actuator_exploitation": "MCP07",
    "teleport_app_enumeration": "MCP07",
    "remote_access": "MCP05",
    "teleport_bot_overprivilege": "MCP02",
    # A live tasks/list and an unsolicited task. The auth and guessable-ID
    # findings carry MCP-T11 and map through it.
    "tasks_extension": "MCP07",
    # Webhook rules and anonymous polling. The SSRF and poll findings carry
    # MCP-T06 and MCP-T11 and map through them.
    "events_extension": "MCP07",
}


def _category_for(f: Finding) -> str | None:
    return TAXONOMY_TO_OWASP.get(f.taxonomy_id) or CHECK_TO_OWASP.get(f.check)


@dataclass(frozen=True)
class _View:
    """One OWASP list, derived from the MCP category plus overrides."""

    key: str
    title: str
    edition: str
    categories: dict[str, str]
    from_mcp: dict[str, str | None]
    by_taxonomy: dict[str, str]
    by_check: dict[str, str]
    out_of_scope: frozenset[str]
    unmapped_reason: str
    out_of_scope_note: str = _MODEL_SIDE

    def category_for(self, f: Finding) -> str | None:
        mcp = _category_for(f)
        return (
            self.by_check.get(f.check)
            or self.by_taxonomy.get(f.taxonomy_id)
            or (self.from_mcp[mcp] if mcp else None)
        )


_LLM_VIEWS: dict[LlmEdition, _View] = {
    "2025": _View(
        key="owasp_llm",
        title="OWASP Top 10 for LLM Applications (2025) alignment",
        edition="2025",
        categories=OWASP_LLM_TOP10,
        from_mcp=OWASP_MCP_TO_LLM,
        by_taxonomy=TAXONOMY_TO_OWASP_LLM,
        by_check=CHECK_TO_OWASP_LLM,
        out_of_scope=LLM_OUT_OF_SCOPE,
        unmapped_reason="no LLM Top 10 counterpart",
    ),
    "2026": _View(
        key="owasp_llm",
        title="OWASP Top 10 for LLM Applications (2026) alignment",
        edition="2026",
        categories=OWASP_LLM_TOP10_2026,
        from_mcp=OWASP_MCP_TO_LLM_2026,
        by_taxonomy=TAXONOMY_TO_OWASP_LLM_2026,
        by_check=CHECK_TO_OWASP_LLM_2026,
        out_of_scope=LLM_OUT_OF_SCOPE_2026,
        unmapped_reason="no LLM Top 10 counterpart",
    ),
}

_AGENTIC: _View = _View(
    key="owasp_agentic",
    title="OWASP Top 10 for Agentic Applications (2026) alignment",
    edition="2026",
    categories=OWASP_AGENTIC_TOP10,
    from_mcp=OWASP_MCP_TO_AGENTIC,
    by_taxonomy=TAXONOMY_TO_OWASP_AGENTIC,
    by_check=CHECK_TO_OWASP_AGENTIC,
    out_of_scope=AGENTIC_OUT_OF_SCOPE,
    unmapped_reason="no Agentic Top 10 counterpart",
    out_of_scope_note="(agent or human behavior: out of scope for an MCP server scan)",
)


def _tally(findings: Iterable[Finding]) -> dict[str, int]:
    c: Counter[str] = Counter(f.severity for f in findings)
    return {s: c[s] for s in _SEV_ORDER if c.get(s, 0) > 0}


def _block(findings: list[Finding]) -> dict[str, Any]:
    return {
        "finding_count": len(findings),
        "severity_tally": _tally(findings),
        "findings": [
            {
                "target": f.target,
                "check": f.check,
                "severity": f.severity,
                "title": f.title,
                "taxonomy_id": f.taxonomy_id,
            }
            for f in findings
        ],
    }


def _build(
    results: list[TargetResult],
    key: str,
    categories: dict[str, str],
    category_for: Callable[[Finding], str | None],
    extra: Callable[[str], dict[str, Any]] = lambda _cat: {},
) -> dict[str, Any]:
    by_cat: dict[str, list[Finding]] = defaultdict(list)
    unmapped: list[Finding] = []

    for r in results:
        for f in r.findings:
            cat = category_for(f)
            if cat:
                by_cat[cat].append(f)
            else:
                unmapped.append(f)

    out: dict[str, Any] = {"schema": "v1", key: {}}
    total = 0
    for cat_id, name in categories.items():
        findings = by_cat.get(cat_id, [])
        total += len(findings)
        out[key][cat_id] = {"name": name, **extra(cat_id), **_block(findings)}
    if unmapped:
        out["unmapped"] = _block(unmapped)
        total += len(unmapped)
    out["total_findings"] = total
    return out


def build_owasp(results: list[TargetResult]) -> dict[str, Any]:
    """Group findings from all targets by OWASP MCP Top 10 category.

    Returns a versioned dict with every canonical category present (empty
    buckets included — an alignment report exists to show coverage gaps),
    plus an "unmapped" bucket for findings with no recognized taxonomy_id.
    """
    return _build(results, "owasp_mcp", OWASP_MCP_TOP10, _category_for)


def _view_report(results: list[TargetResult], view: _View) -> dict[str, Any]:
    report = _build(
        results,
        view.key,
        view.categories,
        view.category_for,
        lambda cat: {"in_scope": cat not in view.out_of_scope},
    )
    report["edition"] = view.edition
    return report


def _print_view(
    results: list[TargetResult], view: _View, console: Console | None
) -> None:
    _render(
        _view_report(results, view),
        view.key,
        view.categories,
        view.title,
        view.unmapped_reason,
        console,
        view.out_of_scope_note,
    )


def build_owasp_llm(
    results: list[TargetResult], edition: LlmEdition = "2026"
) -> dict[str, Any]:
    """Group findings by OWASP Top 10 for LLM Applications category.

    Same shape as build_owasp, keyed "owasp_llm", plus "edition". Each
    category carries in_scope; out-of-scope ones are model-side and never
    receive findings.
    """
    return _view_report(results, _LLM_VIEWS[edition])


def print_owasp(results: list[TargetResult], console: Console | None = None) -> None:
    """Render the OWASP MCP Top 10 alignment report."""
    _render(
        build_owasp(results),
        "owasp_mcp",
        OWASP_MCP_TOP10,
        "OWASP MCP Top 10 alignment",
        "no taxonomy mapping",
        console,
    )


def print_owasp_llm(
    results: list[TargetResult],
    console: Console | None = None,
    edition: LlmEdition = "2026",
) -> None:
    """Render the OWASP Top 10 for LLM Applications alignment report."""
    _print_view(results, _LLM_VIEWS[edition], console)


def build_owasp_agentic(results: list[TargetResult]) -> dict[str, Any]:
    """Group findings by OWASP Top 10 for Agentic Applications category.

    Same shape as build_owasp_llm, keyed "owasp_agentic".
    """
    return _view_report(results, _AGENTIC)


def print_owasp_agentic(
    results: list[TargetResult], console: Console | None = None
) -> None:
    """Render the OWASP Top 10 for Agentic Applications alignment report."""
    _print_view(results, _AGENTIC, console)


def _render(
    report: dict[str, Any],
    key: str,
    categories: dict[str, str],
    title: str,
    unmapped_reason: str,
    console: Console | None,
    out_of_scope_note: str = _MODEL_SIDE,
) -> None:
    from mcpnuke.core.constants import SEV_COLOR

    total = report["total_findings"]

    def _write(line: str = "") -> None:
        if console is not None:
            console.print(line)
        else:
            print(line)

    header = f"── {title} ({total} finding(s)) ──"
    _write()
    _write(f"[bold]{header}[/bold]" if console else header)

    for cat_id, name in categories.items():
        block = report[key][cat_id]
        count = block["finding_count"]
        if console is not None:
            _write(f"\n[bold cyan]{cat_id} — {name}[/]")
        else:
            _write(f"\n{cat_id} — {name}")
        if not block.get("in_scope", True):
            _write(f"  {out_of_scope_note}")
            continue
        if count == 0:
            _write("  (no findings fired)")
            continue
        tally_s = ", ".join(f"{s}={n}" for s, n in block["severity_tally"].items())
        _write(f"  {count} finding(s): {tally_s}")
        for f in block["findings"][:10]:
            sev = f["severity"]
            if console is not None:
                color = SEV_COLOR.get(sev, "dim")
                _write(f"    [{color}]{sev:8s}[/] {f['check']:25s} {escape(f['title'])}")
            else:
                _write(f"    {sev:8s} {f['check']:25s} {f['title']}")
        if count > 10:
            _write(f"    ... and {count - 10} more")

    unmapped = report.get("unmapped")
    if unmapped:
        _write()
        line = f"Unmapped ({unmapped_reason} — {unmapped['finding_count']} finding(s))"
        _write(f"[bold]{line}[/bold]" if console else line)
        for f in unmapped["findings"][:10]:
            title = escape(f['title']) if console is not None else f['title']
            _write(f"    {f['severity']:8s} {f['check']:25s} {title}")
