"""OWASP Top 10 for Agentic Applications (2026) alignment reporting.

A third view over the same findings. ASI09 and ASI10 describe agent or
human behavior, which a server scan cannot observe.
"""

from __future__ import annotations

import io

import pytest
from rich.console import Console

from mcpnuke.core.models import Finding, TargetResult
from mcpnuke.reporting import build_owasp_agentic, print_owasp_agentic
from mcpnuke.reporting.owasp import (
    AGENTIC_OUT_OF_SCOPE,
    OWASP_AGENTIC_TOP10,
    OWASP_MCP_TO_AGENTIC,
    OWASP_MCP_TOP10,
)


def _finding(taxonomy_id: str = "", check: str = "c", title: str = "t") -> Finding:
    return Finding(
        target="http://t",
        check=check,
        severity="HIGH",
        title=title,
        detail="d",
        taxonomy_id=taxonomy_id,
    )


def _results(*findings: Finding) -> list[TargetResult]:
    r = TargetResult(url="http://t")
    r.findings.extend(findings)
    return [r]


def _bucket_of(finding: Finding) -> str:
    report = build_owasp_agentic(_results(finding))
    lit = [cat for cat, block in report["owasp_agentic"].items() if block["finding_count"]]
    if "unmapped" in report:
        lit.append("unmapped")
    assert len(lit) == 1, lit
    return lit[0]


class TestContract:
    def test_ten_categories_in_order(self) -> None:
        assert list(OWASP_AGENTIC_TOP10) == [f"ASI{i:02d}" for i in range(1, 11)]

    def test_every_mcp_category_has_an_explicit_answer(self) -> None:
        assert set(OWASP_MCP_TO_AGENTIC) == set(OWASP_MCP_TOP10)
        for mcp, asi in OWASP_MCP_TO_AGENTIC.items():
            if asi is not None:
                assert asi in OWASP_AGENTIC_TOP10, mcp
                assert asi not in AGENTIC_OUT_OF_SCOPE, mcp

    def test_out_of_scope_is_rogue_agent_behavior(self) -> None:
        assert {"ASI10"} == AGENTIC_OUT_OF_SCOPE


class TestBucketing:
    @pytest.mark.parametrize(
        ("finding", "expected"),
        [
            (_finding("MCP-T21"), "ASI03"),  # MCP01
            (_finding("MCP-T25"), "ASI03"),  # MCP02
            (_finding("", check="tool_poisoning"), "ASI04"),  # MCP03
            (_finding("MCP-T08"), "ASI04"),  # MCP04
            (_finding("", check="code_execution"), "ASI05"),  # MCP05
            (_finding("MCP-T02"), "ASI01"),  # MCP06
            (_finding("MCP-T20"), "ASI03"),  # MCP07
            (_finding("", check="shadow_mcp_server"), "ASI04"),  # MCP09
            (_finding("MCP-T11"), "ASI06"),  # MCP10
        ],
    )
    def test_follows_the_mcp_category(self, finding: Finding, expected: str) -> None:
        assert _bucket_of(finding) == expected

    @pytest.mark.parametrize(
        ("finding", "expected"),
        [
            (_finding("MCP-T06"), "ASI02"),  # SSRF is not code execution
            (_finding("MCP-T10"), "ASI02"),
            (_finding("MCP-T12"), "ASI02"),
            (_finding("MCP-T27"), "ASI02"),
            (_finding("MCP-T31"), "ASI02"),
            (_finding("MCP-T51"), "ASI02"),
            (_finding("MCP-T45"), "ASI07"),
            (_finding("MCP-T05", check="insecure_agent_comms"), "ASI07"),
            (_finding("MCP-T10", check="agentic_loop"), "ASI08"),
            (_finding("MCP-T10", check="agentic_loop_behavioral"), "ASI08"),
            (_finding("", check="tool_annotation_deception"), "ASI09"),
        ],
    )
    def test_overrides(self, finding: Finding, expected: str) -> None:
        assert _bucket_of(finding) == expected

    def test_audit_stays_unmapped(self) -> None:
        assert _bucket_of(_finding("MCP-T13")) == "unmapped"


class TestReport:
    def test_shape_and_edition(self) -> None:
        report = build_owasp_agentic(_results(_finding("MCP-T21")))
        assert report["schema"] == "v1"
        assert report["edition"] == "2026"
        assert list(report["owasp_agentic"]) == list(OWASP_AGENTIC_TOP10)
        for cat, block in report["owasp_agentic"].items():
            assert block["name"] == OWASP_AGENTIC_TOP10[cat]
            assert block["in_scope"] is (cat not in AGENTIC_OUT_OF_SCOPE)

    def test_print(self, capsys: pytest.CaptureFixture[str]) -> None:
        print_owasp_agentic(_results(_finding("MCP-T21"), _finding("MCP-T13")))
        out = capsys.readouterr().out
        assert "OWASP Top 10 for Agentic Applications (2026)" in out
        for cat, name in OWASP_AGENTIC_TOP10.items():
            assert f"{cat} — {name}" in out
        note = "(agent or human behavior: out of scope for an MCP server scan)"
        assert out.count(note) == 1
        assert "Unmapped" in out

    def test_console_output_escapes_server_text(self) -> None:
        buf = io.StringIO()
        console = Console(file=buf, width=200, color_system=None)
        print_owasp_agentic(
            _results(_finding("MCP-T21", title="[red]x[/red] \x1b]52;c;AAAA\x07")),
            console=console,
        )
        out = buf.getvalue()
        assert "[red]x[/red]" in out
        assert "\x1b" not in out
