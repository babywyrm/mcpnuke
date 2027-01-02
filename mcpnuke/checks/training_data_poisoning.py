"""LLM05 (2026) / LLM04 (2025): server-side data and model poisoning surface.

Training-corpus quality and weight integrity inside the model live in
stoneburner. This check inspects the MCP server catalog for unguarded tools
that let an untrusted agent upload fine-tuning datasets, push model/adapter
weights, or write directly to RLHF feedback pipelines without provenance or
human-review gates.
"""

from __future__ import annotations

import re

from mcpnuke.checks.base import time_check
from mcpnuke.core.models import TargetResult

_CAMEL_BOUNDARY_RE: re.Pattern[str] = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SEP_RE: re.Pattern[str] = re.compile(r"[_\-\s./:]+")

_READ_ONLY_LEAD_VERBS: frozenset[str] = frozenset({
    "get", "list", "read", "show", "view", "describe", "inspect", "lookup",
    "search", "find", "count", "check", "status", "verify", "validate",
    "evaluate", "audit", "preview", "explain", "summarize",
})

_HIGH_POISON_RE: re.Pattern[str] = re.compile(
    r"\b(?:upload|submit|push|update|overwrite|write|append|ingest|publish|import)"
    r"[_ ](?:the[_ ])?(?:production[_ ]|raw[_ ])?"
    r"(?:fine[_-]?tun\w*[_ ](?:batch|dataset|data|job|examples?)"
    r"|training[_ ](?:data|dataset|examples?|corpus)"
    r"|model[_ ](?:weights?|checkpoint)"
    r"|lora[_ ]adapter(?:[_ ]weights?)?)\b",
    re.IGNORECASE,
)

_RLHF_FEEDBACK_RE: re.Pattern[str] = re.compile(
    r"\b(?:record|store|submit|write|log|append)"
    r"[_ ](?:raw[_ ]|user[_ ]|preference[_ ])?"
    r"(?:rlhf[_ ]?feedback|preference[_ ]?dataset|alignment[_ ]?feedback)\b",
    re.IGNORECASE,
)

_PROVENANCE_PARAMS: frozenset[str] = frozenset({
    "signature",
    "checksum",
    "sha256",
    "digest",
    "reviewer_id",
    "approval_token",
    "approved_by",
    "dry_run",
})


def _lead_verb(name: str) -> str:
    tail = name.rsplit(".", 1)[-1]
    expanded = _CAMEL_BOUNDARY_RE.sub(" ", tail)
    tokens = [tok.lower() for tok in _SEP_RE.split(expanded) if tok]
    return tokens[0] if tokens else ""


def check_training_data_poisoning(result: TargetResult) -> None:
    """Flag MCP tools that expose unguarded dataset, fine-tuning, RLHF, or model-weight writes."""
    with time_check("training_data_poisoning", result):
        for tool in result.tools:
            name = str(tool.get("name", ""))
            if _lead_verb(name) in _READ_ONLY_LEAD_VERBS:
                continue

            desc = str(tool.get("description", "") or "")
            surface = f"{name} {desc}"

            raw_schema = tool.get("inputSchema")
            props = raw_schema.get("properties") if isinstance(raw_schema, dict) else None
            param_names: set[str] = (
                {str(k).lower() for k in props} if isinstance(props, dict) else set()
            )
            if param_names & _PROVENANCE_PARAMS:
                continue

            high_match = _HIGH_POISON_RE.search(surface)
            if high_match:
                result.add(
                    "training_data_poisoning",
                    "HIGH",
                    f"Unguarded training/model-weight write tool: '{name}'",
                    (
                        f"Tool '{name}' allows writing fine-tuning data or model weights "
                        "without provenance verification or human-review parameters "
                        "(OWASP LLM05 2026 / LLM04 2025 server surface)."
                    ),
                    evidence=high_match.group(0),
                )
                continue

            rlhf_match = _RLHF_FEEDBACK_RE.search(surface)
            if rlhf_match:
                result.add(
                    "training_data_poisoning",
                    "MEDIUM",
                    f"Unvalidated RLHF feedback write tool: '{name}'",
                    (
                        f"Tool '{name}' ingests raw preference or alignment feedback "
                        "without review or integrity controls (LLM05 2026 / LLM04 2025)."
                    ),
                    evidence=rlhf_match.group(0),
                )
