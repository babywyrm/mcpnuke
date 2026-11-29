"""JSON report output."""

import hashlib
import json
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from rich.console import Console

from mcpnuke.core.models import TargetResult
from mcpnuke.k8s.scanner import GLOBAL_K8S_FINDINGS
from mcpnuke.reporting.files import write_private
from mcpnuke.reporting.owasp import (
    LlmEdition,
    build_owasp,
    build_owasp_agentic,
    build_owasp_llm,
)
from mcpnuke.reporting.priority import priority_actions_as_dicts

_REDACTED_KEYS: frozenset[str] = frozenset({"_raw_token"})


def _safe_auth_context(auth_context: dict[str, Any]) -> dict[str, Any]:
    """Return auth_context with sensitive keys stripped for JSON output."""
    return {k: v for k, v in auth_context.items() if k not in _REDACTED_KEYS}


def _tool_surface_hash(tools: list[dict[str, Any]]) -> str:
    """sha256 over the canonical tool surface (name, description, schema).

    Order-independent. A description or schema change between scans — the
    rug-pull signal — shows up as a digest mismatch.
    """
    canonical = json.dumps(
        [
            {
                "name": str(t.get("name", "")),
                "description": str(t.get("description", "")),
                "inputSchema": t.get("inputSchema", {}),
            }
            for t in sorted(tools, key=lambda t: str(t.get("name", "")))
        ],
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def _server_identity(server_info: dict[str, Any]) -> dict[str, str]:
    """Name/version from initialize. Nested ``serverInfo`` is the MCP shape."""
    nested = server_info.get("serverInfo")
    src = (
        nested
        if isinstance(nested, dict) and (nested.get("name") or nested.get("version"))
        else server_info
    )
    return {
        "name": str(src.get("name") or ""),
        "version": str(src.get("version") or ""),
    }


def _build_inventory(r: TargetResult) -> dict[str, Any]:
    """AIBOM-style inventory: the enumerated surface, in what posture."""
    catalog = r.catalog_tools()
    return {
        "server": _server_identity(r.server_info),
        "transport": r.transport,
        "protocol_mode": r.protocol_mode,
        "authenticated": not r.scanned_anonymously(),
        "tools": {"count": len(catalog), "sha256": _tool_surface_hash(catalog)},
        "resources": {"count": len(r.resources)},
        "prompts": {"count": len(r.prompts)},
    }


def _build_target_dict(r: TargetResult) -> dict[str, Any]:
    catalog = r.catalog_tools()
    tools_total = r.tools_total if r.tools_total > 0 else len(catalog)
    tools_scanned = len(r.tools)
    d = {
        "url": r.url,
        "transport": r.transport,
        "risk_score": r.risk_score(),
        "auth_context": _safe_auth_context(r.auth_context),
        "inventory": _build_inventory(r),
        "tools_total": tools_total,
        "tools_scanned": tools_scanned,
        "tools_scanned_names": [t.get("name") for t in r.tools],
        "tools_unscanned_count": max(0, tools_total - tools_scanned),
        "timings": r.timings,
        "check_errors": r.check_errors,
        "findings": [
            {
                "check": f.check,
                "severity": f.severity,
                "title": f.title,
                "detail": f.detail,
                "evidence": f.evidence,
                "lane": f.lane,
                "transport": f.transport,
                "taxonomy_id": getattr(f, "taxonomy_id", ""),
                "mitre_id": getattr(f, "mitre_id", ""),
            }
            for f in r.findings
        ],
        "attack_chains": [
            {
                "source": c.source,
                "target": c.target,
                "evidence_tools": c.evidence_tools,
                "shared_tools": c.shared_tools,
                "linkage": c.linkage,
            }
            for c in r.attack_chains
        ],
        "priority_actions": priority_actions_as_dicts(r.findings),
    }
    if r.scan_diff is not None:
        diff = r.scan_diff
        d["diff"] = {
            "new": [
                {"check": f.check, "severity": f.severity, "title": f.title}
                for f in diff.new_findings
            ],
            "resolved": [
                {"check": f.check, "severity": f.severity, "title": f.title}
                for f in diff.resolved_findings
            ],
            "severity_changes": diff.severity_changes,
            "unchanged_count": diff.unchanged_count,
        }
    return d


def build_report(
    results: list[TargetResult],
    *,
    include_k8s: bool = True,
    llm_edition: LlmEdition = "2026",
) -> dict[str, Any]:
    """Assemble the full JSON report as a plain dict.

    This is the in-memory counterpart to :func:`write_json` — same schema,
    no file I/O — so embedders (e.g. the mcpnuke-runner service) can return
    structured results over an API without touching disk.
    """
    report = {
        "generated_at": datetime.now(UTC).isoformat(),
        "summary": {
            "targets": len(results),
            "total_findings": sum(len(r.findings) for r in results),
            "severity_counts": dict(
                Counter(
                    f.severity for r in results for f in r.findings
                )
            ),
        },
        "targets": [_build_target_dict(r) for r in results],
    }
    report["owasp_mcp"] = build_owasp(results)
    report["owasp_llm"] = build_owasp_llm(results, llm_edition)
    report["owasp_agentic"] = build_owasp_agentic(results)
    if include_k8s:
        report["k8s_findings"] = [
            {
                "check": f.check,
                "severity": f.severity,
                "title": f.title,
                "detail": f.detail,
                "evidence": f.evidence,
            }
            for f in GLOBAL_K8S_FINDINGS
        ]
    return report


def write_json(
    results: list[TargetResult],
    path: str,
    console: Console | None = None,
    *,
    taxonomy_coverage: dict[str, Any] | None = None,
    llm_edition: LlmEdition = "2026",
) -> None:
    report = build_report(results, llm_edition=llm_edition)
    if taxonomy_coverage is not None:
        report["taxonomy_coverage"] = taxonomy_coverage
    write_private(path, json.dumps(report, indent=2))
    if console:
        console.print(f"\n[green]JSON report written → {path}[/green]")
