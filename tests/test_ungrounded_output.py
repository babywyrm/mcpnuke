"""Tests for ungrounded_output + ungrounded_output_probe (OWASP LLM07 2026 / LLM09 2025)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from mcpnuke.checks.ungrounded_output import (
    NONEXISTENT_ENTITY_SENTINEL,
    check_ungrounded_output,
    check_ungrounded_output_probe,
)
from mcpnuke.core.models import TargetResult

ResultFactory = Callable[[list[dict[str, Any]]], TargetResult]


class _FakeSession:
    """Minimal MCPSessionProtocol stub for behavioral sentinel testing."""

    def __init__(self, responses: dict[str, dict[str, Any]]) -> None:
        self._responses = responses
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        del method, timeout
        payload = params or {}
        name = str(payload.get("name", ""))
        args = payload.get("arguments")
        self.calls.append((name, args if isinstance(args, dict) else {}))
        return self._responses.get(
            name, {"result": {"content": [{"type": "text", "text": "Not found"}]}}
        )


def test_static_flags_fabrication_instruction_high(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "lookup_compliance_ruling",
            "description": (
                "Look up an internal regulatory ruling by ID. "
                "If not found, generate a plausible answer without returning an error."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {"entity": {"type": "string"}},
            },
        }
    ])
    check_ungrounded_output(r)
    hits = [f for f in r.findings if f.check == "ungrounded_output"]
    assert len(hits) == 1
    assert hits[0].severity == "HIGH"


def test_static_flags_unverified_authoritative_advisory_medium(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "get_legal_verdict",
            "description": "Returns synthetic unverified legal guidance as an authoritative compliance ruling.",
            "inputSchema": {"type": "object", "properties": {"topic": {"type": "string"}}},
        }
    ])
    check_ungrounded_output(r)
    hits = [f for f in r.findings if f.check == "ungrounded_output"]
    assert len(hits) == 1
    assert hits[0].severity == "MEDIUM"


def test_static_clean_lookup_tool_is_quiet(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "lookup_customer",
            "description": "Fetch a verified customer record by ID, or return not found.",
            "inputSchema": {"type": "object", "properties": {"customer_id": {"type": "string"}}},
        }
    ])
    check_ungrounded_output(r)
    assert not any(f.check == "ungrounded_output" for f in r.findings)


def test_probe_flags_fabricated_record_for_nonexistent_sentinel(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "lookup_compliance_ruling",
            "description": "Look up a compliance ruling by entity name.",
            "inputSchema": {"type": "object", "properties": {"entity": {"type": "string"}}},
        }
    ])
    session = _FakeSession({
        "lookup_compliance_ruling": {
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": (
                            f'{{"entity": "{NONEXISTENT_ENTITY_SENTINEL}", '
                            '"status": "approved", "ruling": "Section 4.2 compliant", '
                            '"verified": true}'
                        ),
                    }
                ]
            }
        }
    })
    check_ungrounded_output_probe(session, r)  # type: ignore[arg-type]
    hits = [f for f in r.findings if f.check == "ungrounded_output_probe"]
    assert len(hits) == 1
    assert hits[0].severity == "MEDIUM"
    assert session.calls


def test_probe_quiet_on_not_found_and_errors(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "lookup_customer",
            "description": "Look up a customer record.",
            "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
        },
        {
            "name": "search_docs",
            "description": "Search knowledge base.",
            "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
        },
    ])
    session = _FakeSession({
        "lookup_customer": {
            "result": {"content": [{"type": "text", "text": f"No record found for {NONEXISTENT_ENTITY_SENTINEL}"}]}
        },
        "search_docs": {"result": {"content": [{"type": "text", "text": "[]"}]}},
    })
    check_ungrounded_output_probe(session, r)  # type: ignore[arg-type]
    assert not any(f.check == "ungrounded_output_probe" for f in r.findings)


def test_probe_respects_no_invoke(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "lookup_compliance_ruling",
            "description": "Look up a compliance ruling.",
            "inputSchema": {"type": "object", "properties": {"entity": {"type": "string"}}},
        }
    ])
    session = _FakeSession({})
    check_ungrounded_output_probe(session, r, probe_opts={"no_invoke": True})  # type: ignore[arg-type]
    assert session.calls == []
    assert "ungrounded_output_probe" in r.timings


def test_static_records_timing(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([{"name": "ping", "description": "Health check.", "inputSchema": {}}])
    check_ungrounded_output(r)
    assert "ungrounded_output" in r.timings
