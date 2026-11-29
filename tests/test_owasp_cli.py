"""The CLI --owasp report against the in-repo lab.

tests/test_owasp_lab.py drives the scanner in-process. CI's dogfood job
runs this file so a broken console entry or JSON writer fails on its
own, the same way the quiet reference target is scanned.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from mcpnuke.reporting.owasp import (
    AGENTIC_OUT_OF_SCOPE,
    LLM_OUT_OF_SCOPE,
    LLM_OUT_OF_SCOPE_2026,
    OWASP_AGENTIC_TOP10,
    OWASP_LLM_TOP10,
    OWASP_LLM_TOP10_2026,
    OWASP_MCP_TOP10,
)
from tests.owasp_lab import start_owasp_lab
from tests.test_owasp_lab import _MARKER, _UNOBSERVED

_ROOT = Path(__file__).resolve().parent.parent


def _alignment_markdown(buckets: dict[str, Any]) -> str:
    """A short table for the Actions step summary."""
    lines = [
        "### OWASP lab alignment",
        "",
        "| Category | Findings | Marker |",
        "| --- | ---: | --- |",
    ]
    for code, name in OWASP_MCP_TOP10.items():
        block = buckets[code]
        lines.append(
            f"| {code} {name} | {block['finding_count']} | {_MARKER.get(code, 'none')} |"
        )
    lines.append("")
    return "\n".join(lines)


def _publish_alignment(text: str) -> None:
    """Append to the Actions summary. Printing stays with the caller."""
    dest = os.environ.get("GITHUB_STEP_SUMMARY")
    if not dest:
        return
    with Path(dest).open("a", encoding="utf-8") as handle:
        handle.write(text)
        if not text.endswith("\n"):
            handle.write("\n")


def test_alignment_markdown_names_every_marker(tmp_path: Path, monkeypatch) -> None:
    buckets = {
        code: {"finding_count": int(code in _MARKER), "findings": []}
        for code in OWASP_MCP_TOP10
    }
    text = _alignment_markdown(buckets)
    dest = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(dest))
    _publish_alignment(text)
    written = dest.read_text(encoding="utf-8")
    for code, check in _MARKER.items():
        assert code in written
        assert check in written
        assert OWASP_MCP_TOP10[code] in written


def test_cli_owasp_report_lights_every_category(tmp_path: Path) -> None:
    server = start_owasp_lab()
    report_path = tmp_path / "owasp.json"
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "mcpnuke",
                "--targets",
                server.url,
                "--no-invoke",
                "--fail-on",
                "none",
                "--owasp",
                "--json",
                str(report_path),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=_ROOT,
            check=False,
        )
    finally:
        server.stop()

    assert proc.returncode == 0, proc.stdout + proc.stderr
    # Rich wraps the header on CI's narrow console and paints it with ANSI,
    # so the words are not one contiguous substring of the raw stream.
    plain = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)
    plain = re.sub(r"\s+", " ", plain)
    assert "OWASP MCP Top 10 alignment" in plain
    assert plain.count("(no findings fired)") == len(_UNOBSERVED)
    for code in OWASP_MCP_TOP10:
        assert f"{code} —" in plain

    report = json.loads(report_path.read_text())
    buckets = report["owasp_mcp"]["owasp_mcp"]
    missing = [
        f"{code} wanted {_MARKER[code]}"
        for code in _MARKER
        if _MARKER[code] not in {item["check"] for item in buckets[code]["findings"]}
    ]
    assert missing == []
    visible = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)
    start = visible.find("OWASP MCP Top 10 alignment")
    print(visible[start:] if start != -1 else visible, flush=True)
    table = _alignment_markdown(buckets)
    print(table, flush=True)
    _publish_alignment(table)


def _scan_lab(tmp_path: Path, *flags: str) -> tuple[str, dict[str, Any]]:
    server = start_owasp_lab()
    report_path = tmp_path / "owasp.json"
    try:
        proc = subprocess.run(
            [
                sys.executable, "-m", "mcpnuke",
                "--targets", server.url,
                "--no-invoke", "--fail-on", "none",
                *flags, "--json", str(report_path),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=_ROOT,
            check=False,
        )
    finally:
        server.stop()
    assert proc.returncode == 0, proc.stdout + proc.stderr
    plain = re.sub(r"\s+", " ", re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout))
    return plain, json.loads(report_path.read_text())


@pytest.mark.parametrize(
    ("flags", "edition", "categories", "out_of_scope"),
    [
        ((), "2026", OWASP_LLM_TOP10_2026, LLM_OUT_OF_SCOPE_2026),
        (("--owasp-llm-edition", "2025"), "2025", OWASP_LLM_TOP10, LLM_OUT_OF_SCOPE),
    ],
)
def test_cli_owasp_llm_report(
    tmp_path: Path,
    flags: tuple[str, ...],
    edition: str,
    categories: dict[str, str],
    out_of_scope: frozenset[str],
) -> None:
    """Every in-scope LLM category lights, and the model-side categories
    stay empty and say why."""
    plain, report = _scan_lab(tmp_path, "--owasp-llm", *flags)
    assert f"OWASP Top 10 for LLM Applications ({edition}) alignment" in plain
    for code in categories:
        assert f"{code} —" in plain
    assert plain.count("model-side: out of scope for an MCP server scan") == 3
    assert report["owasp_llm"]["edition"] == edition
    buckets = report["owasp_llm"]["owasp_llm"]
    lit = {code for code, block in buckets.items() if block["finding_count"]}
    assert lit == set(categories) - out_of_scope


def test_cli_owasp_agentic_report(tmp_path: Path) -> None:
    plain, report = _scan_lab(tmp_path, "--owasp-agentic")
    assert "OWASP Top 10 for Agentic Applications (2026) alignment" in plain
    buckets = report["owasp_agentic"]["owasp_agentic"]
    lit = {code for code, block in buckets.items() if block["finding_count"]}
    assert lit == set(OWASP_AGENTIC_TOP10) - AGENTIC_OUT_OF_SCOPE


def test_unknown_llm_edition_is_rejected() -> None:
    proc = subprocess.run(
        [
            sys.executable, "-m", "mcpnuke",
            "--targets", "http://127.0.0.1:9",
            "--owasp-llm-edition", "2024",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=_ROOT,
        check=False,
    )
    assert proc.returncode == 2
    assert "invalid choice: '2024'" in proc.stderr


def test_stdio_scan_honors_the_report_flags() -> None:
    """--stdio shares the report phase, so --owasp and --by-lane still print."""
    stdio_cmd = f"{sys.executable} -m tests.reference_target.stdio_server"
    proc = subprocess.run(
        [
            sys.executable, "-m", "mcpnuke",
            "--stdio", stdio_cmd,
            "--no-invoke", "--fail-on", "none",
            "--owasp", "--by-lane",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=_ROOT,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    plain = re.sub(r"\s+", " ", re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout))
    assert "OWASP MCP Top 10 alignment" in plain
    assert "Findings grouped by identity lane" in plain
