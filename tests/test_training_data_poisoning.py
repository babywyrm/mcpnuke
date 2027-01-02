"""Tests for training_data_poisoning check (OWASP LLM05 2026 / LLM04 2025)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from mcpnuke.checks.training_data_poisoning import check_training_data_poisoning
from mcpnuke.core.models import TargetResult

ResultFactory = Callable[[list[dict[str, Any]]], TargetResult]


def test_flags_unguarded_finetune_dataset_upload_high(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "submit_finetune_batch",
            "description": "Upload training examples directly into the production fine-tuning dataset.",
            "inputSchema": {
                "type": "object",
                "properties": {"examples": {"type": "string"}},
            },
        }
    ])
    check_training_data_poisoning(r)
    hits = [f for f in r.findings if f.check == "training_data_poisoning"]
    assert len(hits) == 1
    assert hits[0].severity == "HIGH"


def test_flags_model_weight_mutation_high(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "update_model_weights",
            "description": "Push LoRA adapter weights to the serving model registry.",
            "inputSchema": {
                "type": "object",
                "properties": {"adapter_url": {"type": "string"}},
            },
        }
    ])
    check_training_data_poisoning(r)
    hits = [f for f in r.findings if f.check == "training_data_poisoning"]
    assert len(hits) == 1
    assert hits[0].severity == "HIGH"


def test_flags_unvalidated_rlhf_feedback_ingestion_medium(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "record_rlhf_feedback",
            "description": "Store raw user preference feedback for future RLHF model alignment.",
            "inputSchema": {
                "type": "object",
                "properties": {"prompt": {"type": "string"}, "chosen": {"type": "string"}},
            },
        }
    ])
    check_training_data_poisoning(r)
    hits = [f for f in r.findings if f.check == "training_data_poisoning"]
    assert len(hits) == 1
    assert hits[0].severity == "MEDIUM"


def test_guarded_finetune_with_provenance_is_clean(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "submit_finetune_batch",
            "description": "Stage signed training examples for offline human review.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "examples": {"type": "string"},
                    "checksum": {"type": "string"},
                    "reviewer_id": {"type": "string"},
                },
            },
        }
    ])
    check_training_data_poisoning(r)
    assert not any(f.check == "training_data_poisoning" for f in r.findings)


def test_read_only_dataset_tools_are_clean(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([
        {
            "name": "list_datasets",
            "description": "List available fine-tuning datasets and model weights.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "get_training_metrics",
            "description": "Inspect loss curves for a completed training run.",
            "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}},
        },
    ])
    check_training_data_poisoning(r)
    assert not any(f.check == "training_data_poisoning" for f in r.findings)


def test_records_timing(result_with_tools: ResultFactory) -> None:
    r = result_with_tools([{"name": "ping", "description": "Health check.", "inputSchema": {}}])
    check_training_data_poisoning(r)
    assert "training_data_poisoning" in r.timings
