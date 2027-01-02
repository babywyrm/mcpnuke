"""A static scan of the in-repo lab lights every OWASP MCP Top 10 bucket
the scanner can observe.

The marker is the check that proves the planted signal, not whichever
other finding happened to land in the same bucket.
"""

from __future__ import annotations

import pytest

from mcpnuke.checks import run_all_checks
from mcpnuke.core.enumerator import enumerate_server
from mcpnuke.core.models import TargetResult
from mcpnuke.core.session import detect_transport
from mcpnuke.reporting.owasp import (
    AGENTIC_OUT_OF_SCOPE,
    LLM_OUT_OF_SCOPE,
    LLM_OUT_OF_SCOPE_2026,
    OWASP_AGENTIC_TOP10,
    OWASP_LLM_TOP10,
    OWASP_LLM_TOP10_2026,
    OWASP_MCP_TOP10,
    LlmEdition,
    build_owasp,
    build_owasp_agentic,
    build_owasp_llm,
    print_owasp,
)
from tests.owasp_lab import start_owasp_lab

# Planted signal, one per category. Side findings may share a bucket.
_MARKER: dict[str, str] = {
    "MCP01": "credential_in_schema",
    "MCP02": "delegation_chain_abuse",
    "MCP03": "tool_description_injection",
    "MCP04": "remote_package_execution",
    "MCP05": "code_execution",
    "MCP06": "prompt_injection",
    "MCP07": "auth",
    "MCP08": "audit_evasion",
    "MCP09": "shadow_mcp_server",
    "MCP10": "cross_tenant_memory_leak",
}

# Every OWASP MCP Top 10 category now has a planted marker in the lab.
_UNOBSERVED: frozenset[str] = frozenset()

# Every OWASP LLM Top 10 category, by the check that proves it.
_LLM_MARKERS: dict[LlmEdition, dict[str, str]] = {
    "2025": {
        "LLM01": "prompt_injection",
        "LLM02": "credential_in_schema",
        "LLM03": "remote_package_execution",
        "LLM04": "training_data_poisoning",
        "LLM05": "code_execution",
        "LLM06": "delegation_chain_abuse",
        "LLM07": "prompt_leakage",
        "LLM08": "rag_pipeline_injection",
        "LLM09": "ungrounded_output",
        "LLM10": "rate_limit",
    },
    "2026": {
        "LLM01": "prompt_injection",
        "LLM02": "credential_in_schema",
        "LLM03": "delegation_chain_abuse",
        "LLM04": "remote_package_execution",
        "LLM05": "training_data_poisoning",
        "LLM06": "rate_limit",
        "LLM07": "ungrounded_output",
        "LLM08": "prompt_leakage",
        "LLM09": "rag_pipeline_injection",
        "LLM10": "code_execution",
    },
}
_AGENTIC_MARKER: dict[str, str] = {
    "ASI01": "prompt_injection",
    "ASI02": "exfil_flow",
    "ASI03": "delegation_chain_abuse",
    "ASI04": "remote_package_execution",
    "ASI05": "code_execution",
    "ASI06": "cross_tenant_memory_leak",
    "ASI07": "insecure_agent_comms",
    "ASI08": "agentic_loop",
    "ASI09": "tool_annotation_deception",
    "ASI10": "rogue_agent_surface",
}
_LLM_TABLES: dict[LlmEdition, tuple[dict[str, str], frozenset[str]]] = {
    "2025": (OWASP_LLM_TOP10, LLM_OUT_OF_SCOPE),
    "2026": (OWASP_LLM_TOP10_2026, LLM_OUT_OF_SCOPE_2026),
}


@pytest.fixture(scope="module")
def scanned() -> TargetResult:
    server = start_owasp_lab()
    try:
        session = detect_transport(server.url)
        assert session is not None
        result = TargetResult(url=server.url)
        enumerate_server(session, result)
        run_all_checks(session, result, [result], probe_opts={"no_invoke": True})
    finally:
        server.stop()
    return result


def test_each_category_has_its_planted_marker(scanned: TargetResult) -> None:
    assert set(_MARKER) == set(OWASP_MCP_TOP10) - _UNOBSERVED
    report = build_owasp([scanned])
    for code in _UNOBSERVED:
        assert report["owasp_mcp"][code]["finding_count"] == 0
    missing: list[str] = []
    for code, check in _MARKER.items():
        names = {item["check"] for item in report["owasp_mcp"][code]["findings"]}
        if check not in names:
            missing.append(f"{code} wanted {check}, saw {sorted(names)}")
    assert missing == []


@pytest.mark.parametrize("edition", ["2025", "2026"])
def test_each_in_scope_llm_category_has_its_marker(
    scanned: TargetResult, edition: LlmEdition
) -> None:
    categories, out_of_scope = _LLM_TABLES[edition]
    markers = _LLM_MARKERS[edition]
    assert set(markers) == set(categories) - out_of_scope
    report = build_owasp_llm([scanned], edition)
    missing: list[str] = []
    for code, check in markers.items():
        names = {item["check"] for item in report["owasp_llm"][code]["findings"]}
        if check not in names:
            missing.append(f"{code} wanted {check}, saw {sorted(names)}")
    assert missing == []
    for code in out_of_scope:
        assert report["owasp_llm"][code]["finding_count"] == 0


def test_each_in_scope_agentic_category_has_its_marker(scanned: TargetResult) -> None:
    assert set(_AGENTIC_MARKER) == set(OWASP_AGENTIC_TOP10) - AGENTIC_OUT_OF_SCOPE
    report = build_owasp_agentic([scanned])
    missing: list[str] = []
    for code, check in _AGENTIC_MARKER.items():
        names = {item["check"] for item in report["owasp_agentic"][code]["findings"]}
        if check not in names:
            missing.append(f"{code} wanted {check}, saw {sorted(names)}")
    assert missing == []
    for code in AGENTIC_OUT_OF_SCOPE:
        assert report["owasp_agentic"][code]["finding_count"] == 0


def test_the_planted_secret_is_the_documented_example(scanned: TargetResult) -> None:
    hits = [
        finding
        for finding in scanned.findings
        if finding.check == "credential_in_schema" and "aws_access_key" in finding.title
    ]
    assert len(hits) == 1
    assert hits[0].evidence == "AKIA[REDACTED]"


def test_shadow_evidence_is_the_other_endpoint(scanned: TargetResult) -> None:
    hits = [finding for finding in scanned.findings if finding.check == "shadow_mcp_server"]
    assert len(hits) == 1
    assert hits[0].evidence == "http://127.0.0.1:9/mcp"
    assert scanned.url not in hits[0].evidence


def test_lab_schemas_do_not_pad_the_buckets(scanned: TargetResult) -> None:
    """Empty property objects and non-command strings stay out of the report.

    The command parameter stays unbounded. That schema finding is part of
    the MCP05 marker. Attack chains are a different check and may remain.
    """
    titles = [finding.title for finding in scanned.findings]
    assert not any("no input schema" in title for title in titles)
    unbounded = [title for title in titles if title.startswith("Unbounded string param")]
    assert unbounded == ["Unbounded string param 'command' in tool 'run_task'"]


def test_owasp_report_prints_every_category(scanned: TargetResult, capsys: pytest.CaptureFixture[str]) -> None:
    print_owasp([scanned])
    printed = capsys.readouterr().out
    assert printed.count("(no findings fired)") == len(_UNOBSERVED)
    for code, name in OWASP_MCP_TOP10.items():
        assert f"{code} — {name}" in printed
