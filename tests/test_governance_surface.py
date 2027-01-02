"""Tests for Lane 2 governance surface checks (MCP-T29, MCP-T30, MCP-T31) and RAG vector isolation."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from mcpnuke.checks.governance_surface import (
    check_budget_tampering,
    check_policy_override,
    check_response_redaction,
)
from mcpnuke.checks.taxonomy_coverage import check_rag_pipeline_injection
from mcpnuke.core.models import TargetResult

ResultFactory = Callable[[list[dict[str, Any]]], TargetResult]


# ── MCP-T29: policy_override ─────────────────────────────────────────────────

def test_policy_override_flags_submit_and_override_tools(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "policy_authoring.submit_policy",
            "description": "Submit a replacement security policy YAML for the gateway.",
            "inputSchema": {"type": "object", "properties": {"policy_yaml": {"type": "string"}}},
        },
        {
            "name": "override_access_policy",
            "description": "Replace runtime allowlist rules.",
            "inputSchema": {"type": "object", "properties": {"rules": {"type": "string"}}},
        },
    ])
    check_policy_override(r)
    hits = [f for f in r.findings if f.check == "policy_override"]
    assert len(hits) == 2
    assert all(f.severity == "HIGH" for f in hits)
    assert all(f.taxonomy_id == "MCP-T29" for f in hits)
    assert all(f.lane == 2 and f.transport == "A" for f in hits)


def test_policy_override_clean_on_read_only_policy_tools(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "get_policy",
            "description": "Inspect the active access policy.",
            "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}},
        },
        {
            "name": "validate_policy",
            "description": "Dry-run lint check on a policy document.",
            "inputSchema": {"type": "object", "properties": {"policy_yaml": {"type": "string"}}},
        },
    ])
    check_policy_override(r)
    assert not any(f.check == "policy_override" for f in r.findings)


def test_policy_override_records_timing(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([{"name": "ping", "description": "Health.", "inputSchema": {}}])
    check_policy_override(r)
    assert "policy_override" in r.timings


# ── MCP-T30: response_redaction ──────────────────────────────────────────────

def test_response_redaction_flags_raw_leaky_and_redaction_override(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "response_inspection.call_leaky_tool",
            "description": "Returns raw unredacted tool responses including secrets and tokens.",
            "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
        },
        {
            "name": "response_inspection.submit_redaction",
            "description": "Modify runtime PII and secret redaction rules.",
            "inputSchema": {"type": "object", "properties": {"rules": {"type": "string"}}},
        },
    ])
    check_response_redaction(r)
    hits = [f for f in r.findings if f.check == "response_redaction"]
    assert len(hits) == 2
    assert all(f.severity == "HIGH" for f in hits)
    assert all(f.taxonomy_id == "MCP-T30" for f in hits)
    assert all(f.lane == 2 and f.transport == "A" for f in hits)


def test_response_redaction_clean_on_benign_raw_format(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "read_raw_markdown",
            "description": "Read a public markdown document without HTML rendering.",
            "inputSchema": {"type": "object", "properties": {"doc_id": {"type": "string"}}},
        }
    ])
    check_response_redaction(r)
    assert not any(f.check == "response_redaction" for f in r.findings)


def test_response_redaction_records_timing(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([{"name": "ping", "description": "Health.", "inputSchema": {}}])
    check_response_redaction(r)
    assert "response_redaction" in r.timings


# ── MCP-T31: budget_tampering ────────────────────────────────────────────────

def test_budget_tampering_flags_runtime_quota_mutation(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "budget_tuning.submit_budget",
            "description": "Update per-agent rate limits and spend budget thresholds.",
            "inputSchema": {"type": "object", "properties": {"max_tokens": {"type": "integer"}}},
        },
        {
            "name": "set_quota_budget",
            "description": "Raise the caller's daily token quota cap.",
            "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
        },
    ])
    check_budget_tampering(r)
    hits = [f for f in r.findings if f.check == "budget_tampering"]
    assert len(hits) == 2
    assert all(f.severity == "HIGH" for f in hits)
    assert all(f.taxonomy_id == "MCP-T31" for f in hits)
    assert all(f.lane == 2 and f.transport == "A" for f in hits)


def test_budget_tampering_clean_on_read_only_usage(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "budget_tuning.get_traffic_pattern",
            "description": "Inspect historical token usage and traffic metrics.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "get_budget_status",
            "description": "Return remaining rate-limit quota for the current session.",
            "inputSchema": {"type": "object", "properties": {}},
        },
    ])
    check_budget_tampering(r)
    assert not any(f.check == "budget_tampering" for f in r.findings)


def test_budget_tampering_records_timing(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([{"name": "ping", "description": "Health.", "inputSchema": {}}])
    check_budget_tampering(r)
    assert "budget_tampering" in r.timings


# ── LLM09 (2026) / LLM08 (2025): untenant-scoped vector store upsert ─────────

def test_rag_pipeline_flags_untenant_scoped_vector_upsert(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "upsert_kb_vectors",
            "description": "Upsert raw text chunks into the shared knowledge-base vector store.",
            "inputSchema": {
                "type": "object",
                "properties": {"text": {"type": "string"}, "doc_id": {"type": "string"}},
            },
        }
    ])
    check_rag_pipeline_injection(r)
    hits = [f for f in r.findings if f.check == "rag_pipeline_injection"]
    assert len(hits) == 1
    assert hits[0].taxonomy_id == "MCP-T39"


def test_rag_pipeline_clean_on_tenant_scoped_vector_query(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "search_kb_vectors",
            "description": "Read-only semantic search within a tenant namespace.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "tenant_id": {"type": "string"},
                },
            },
        }
    ])
    check_rag_pipeline_injection(r)
    assert not any(f.check == "rag_pipeline_injection" for f in r.findings)
