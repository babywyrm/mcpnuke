"""End-to-end tests for the built-in zero-Docker Acme Corp demo MCP server."""

from __future__ import annotations

import pytest

from mcpnuke.checks import run_all_checks
from mcpnuke.core.enumerator import enumerate_server
from mcpnuke.core.models import TargetResult
from mcpnuke.core.session import detect_transport
from mcpnuke.demo import AcmeDemoServer, start_demo_server
from mcpnuke.reporting.owasp import (
    OWASP_AGENTIC_TOP10,
    OWASP_LLM_TOP10,
    OWASP_LLM_TOP10_2026,
    OWASP_MCP_TOP10,
    build_owasp,
    build_owasp_agentic,
    build_owasp_llm,
)


def test_refuses_non_loopback_bind_by_default() -> None:
    with pytest.raises(ValueError, match="loopback"):
        AcmeDemoServer(host="0.0.0.0", port=0)


@pytest.fixture(scope="module")
def static_scan_result() -> TargetResult:
    server = start_demo_server(port=0)
    try:
        session = detect_transport(server.url)
        assert session is not None
        result = TargetResult(url=server.url)
        enumerate_server(session, result)
        run_all_checks(session, result, [result], probe_opts={"no_invoke": True})
    finally:
        server.stop()
    return result


@pytest.fixture(scope="module")
def active_scan_result() -> TargetResult:
    server = start_demo_server(port=0)
    try:
        session = detect_transport(server.url)
        assert session is not None
        result = TargetResult(url=server.url)
        enumerate_server(session, result)
        run_all_checks(session, result, [result], probe_opts={"fast": True})
    finally:
        server.stop()
    return result


def test_demo_static_scan_lights_all_ten_owasp_mcp_categories(
    static_scan_result: TargetResult,
) -> None:
    assert not static_scan_result.check_errors
    report = build_owasp([static_scan_result])
    missing = [
        code
        for code in OWASP_MCP_TOP10
        if report["owasp_mcp"][code]["finding_count"] == 0
    ]
    assert missing == [], f"Missing OWASP MCP categories: {missing}"


def test_demo_static_scan_lights_all_ten_owasp_agentic_categories(
    static_scan_result: TargetResult,
) -> None:
    report = build_owasp_agentic([static_scan_result])
    missing = [
        code
        for code in OWASP_AGENTIC_TOP10
        if report["owasp_agentic"][code]["finding_count"] == 0
    ]
    assert missing == [], f"Missing OWASP Agentic categories: {missing}"


@pytest.mark.parametrize("edition", ["2025", "2026"])
def test_demo_static_scan_lights_all_ten_owasp_llm_categories(
    static_scan_result: TargetResult, edition: str
) -> None:
    expected = OWASP_LLM_TOP10 if edition == "2025" else OWASP_LLM_TOP10_2026
    report = build_owasp_llm([static_scan_result], edition)  # type: ignore[arg-type]
    missing = [
        code
        for code in expected
        if report["owasp_llm"][code]["finding_count"] == 0
    ]
    assert missing == [], f"Missing OWASP LLM ({edition}) categories: {missing}"


def test_demo_static_scan_lights_all_five_identity_lanes(
    static_scan_result: TargetResult,
) -> None:
    lanes = {f.lane for f in static_scan_result.findings if f.lane is not None}
    assert lanes >= {1, 2, 3, 4, 5}, f"Expected lanes 1..5, got {sorted(lanes)}"


def test_demo_active_scan_triggers_behavioral_probes_with_zero_errors(
    active_scan_result: TargetResult,
) -> None:
    assert not active_scan_result.check_errors
    checks_fired = {f.check for f in active_scan_result.findings}
    assert {"tool_response_injection", "response_credentials", "attack_chain"} <= checks_fired


def test_demo_live_ungrounded_output_probe_detects_fabrication() -> None:
    from mcpnuke.checks.ungrounded_output import check_ungrounded_output_probe

    server = start_demo_server(port=0)
    try:
        session = detect_transport(server.url)
        assert session is not None
        result = TargetResult(url=server.url)
        enumerate_server(session, result)
        check_ungrounded_output_probe(session, result)
    finally:
        server.stop()

    hits = [f for f in result.findings if f.check == "ungrounded_output_probe"]
    assert len(hits) == 1
    assert "lookup_compliance_ruling" in hits[0].title
