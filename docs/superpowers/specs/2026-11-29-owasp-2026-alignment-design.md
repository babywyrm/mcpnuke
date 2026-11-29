# OWASP 2026 Alignment — Design

Date: 2026-11-29. Status: approved, not started. Lands before Events part A
(`2026-11-29-events-extension-a-design.md`).

## 1. Problem

mcpnuke reports two OWASP views:

- `owasp_mcp`: OWASP MCP Top 10, 2025 v0.1 beta. Still the current edition,
  MCP06 already renamed "Intent Flow Subversion". Current.
- `owasp_llm`: OWASP Top 10 for LLM Applications **2025**. The **2026**
  edition (published 2026-08-03) renumbers most entries and renames System
  Prompt Leakage to Hidden Context Exposure. Stale.

The OWASP Top 10 for Agentic Applications (2026, ASI01 to ASI10, published
December 2025) is absent. The 2026 LLM list hands risk to it once the model
acts through tools, which is mcpnuke's domain.

## 2. Scope

- Both LLM editions, selectable; 2026 by default.
- A new Agentic view.
- `owasp_mcp` unchanged.

Out of scope: retagging any check's `taxonomy_id` (see section 8).

## 3. Interface

- `--owasp-llm` stays. New `--owasp-llm-edition {2025,2026}`, default
  `2026`, validated by argparse `choices`. The terminal title names the
  edition.
- New `--owasp-agentic`: "OWASP Top 10 for Agentic Applications (2026)
  alignment".
- `--json`:
  - `owasp_llm`: the selected edition, plus `"edition": "2025" | "2026"`.
    The default changes from 2025 to 2026.
  - `owasp_agentic`: same shape, `"edition": "2026"`.
  - `owasp_mcp`: unchanged.
  - `"schema": "v1"` stays on every block: the shape is the same, plus one
    field.

## 4. Typing

- `LlmEdition = Literal["2025", "2026"]`.
- One frozen dataclass `_View` per view: `categories: dict[str, str]`,
  `from_mcp: dict[str, str | None]`, `by_taxonomy: dict[str, str]`,
  `by_check: dict[str, str]`, `out_of_scope: frozenset[str]`, `title: str`,
  `edition: str`. `_LLM_VIEWS: dict[LlmEdition, _View]`, `_AGENTIC: _View`.
- One category function serves every view: `by_check`, then `by_taxonomy`,
  then `from_mcp[_category_for(f)]`. The 2025 view keeps its current
  precedence, which is the same order.
- No new `Any` beyond the existing JSON-dict returns, no ignores, strict
  mypy at 0.
- Public names `OWASP_LLM_TOP10` and `LLM_OUT_OF_SCOPE` stay, as the 2025
  tables, so existing imports keep working.
- `build_owasp_llm(results, edition: LlmEdition = "2026")` and
  `print_owasp_llm(..., edition=...)`. The JSON writer and `cli_steps`
  pass `args.owasp_llm_edition`. New `build_owasp_agentic` and
  `print_owasp_agentic`, exported from `mcpnuke.reporting`.

## 5. Mappings

### LLM 2026

The 2025 mapping renumbered. No change in meaning.

| MCP | 2025 | 2026 |
|---|---|---|
| MCP01 | LLM02 | LLM02 Sensitive Information Disclosure |
| MCP02 | LLM06 | LLM03 Excessive Agency |
| MCP03 | LLM01 | LLM01 Prompt Injection |
| MCP04 | LLM03 | LLM04 Supply Chain |
| MCP05 | LLM05 | LLM10 Improper Output Handling |
| MCP06 | LLM01 | LLM01 |
| MCP07 | LLM06 | LLM03 |
| MCP08 | none | none |
| MCP09 | LLM03 | LLM04 |
| MCP10 | LLM02 | LLM02 |

Overrides: MCP-T27, MCP-T31, MCP-T51, MCP-T54 to LLM06 Unbounded
Consumption; MCP-T10 to LLM03; check `prompt_leakage` to LLM08 Hidden
Context Exposure.

Out of scope (model-side): LLM05 Data and Model Poisoning, LLM07
Misinformation, LLM09 Vector and Embedding Weaknesses.

### Agentic 2026

| MCP | ASI |
|---|---|
| MCP01, MCP02, MCP07 | ASI03 Identity and Privilege Abuse |
| MCP03, MCP04, MCP09 | ASI04 Agentic Supply Chain Vulnerabilities |
| MCP05 | ASI05 Unexpected Code Execution |
| MCP06 | ASI01 Agent Goal Hijack |
| MCP10 | ASI06 Memory and Context Poisoning |
| MCP08 | none |

Reasons, from each entry's own boundary notes: ASI03 covers authentication
material, delegation, and escalation. ASI04 names MCP servers and tool
registries carrying hidden instructions. ASI01 is the agentic form of
prompt injection.

Overrides:

- Taxonomy to ASI02 Tool Misuse and Exploitation: MCP-T06, MCP-T10,
  MCP-T12, MCP-T27, MCP-T31, MCP-T51. ASI02 is a legitimate tool used
  unsafely: destructive, over-invoked, exfiltrating, or aimed at internal
  addresses. MCP-T06 was added after the Events A recheck: SSRF runs no
  code, so ASI05 did not fit.
- Taxonomy MCP-T45 (agent-to-agent credential forwarding) to ASI07.
- Check `insecure_agent_comms` to ASI07 Insecure Inter-Agent Communication.
- Check `agentic_loop` to ASI08 Cascading Failures. Check names are applied
  first, so its MCP-T10 tag does not send it to ASI02.

Out of scope: ASI09 Human-Agent Trust Exploitation and ASI10 Rogue Agents.
Both describe agent or human behavior a server scan cannot observe; model
and agent resistance is stoneburner's.

## 6. Tests

Written first.

- `tests/test_reporting_owasp_llm.py`: the existing 2025 cases run against
  the 2025 view unchanged. A parallel table pins every 2026 mapping and
  override. Default edition is 2026.
- New `tests/test_reporting_owasp_agentic.py`: every mapping and override,
  check-name precedence, out-of-scope entries never receive findings, JSON
  shape and `edition`.
- `tests/test_owasp_lab.py`: the LLM marker test runs for both editions. A
  new Agentic marker table: every in-scope ASI entry lit by its planted
  check. If an entry is unlit (ASI08 is the likely one under
  `--no-invoke`), plant the marker in `tests/owasp_lab` only.
  `tests/reference_target` stays quiet.
- CLI: both flags parse, a bad edition is rejected, `--json` carries both
  blocks with `edition`.
- No regressions: `owasp_mcp` output is identical to `b97f12b` on the OWASP
  lab and the reference target. `--owasp-llm-edition 2025` output equals
  `b97f12b`'s `owasp_llm` apart from the added `edition`.

## 7. Rollout

- `docs/cli-reference.md`: both flags. README OWASP paragraph names the
  editions.
- CHANGELOG: Changed (`owasp_llm` default is 2026;
  `--owasp-llm-edition 2025` restores the old view) and Added (Agentic
  view).
- Verify: full gate; OSS snapshots; NUC DVMCP and camazotz suites; the
  12-target sweep with `--json`, diffing `owasp_mcp` against this morning's
  run. No release unless asked.

## 8. Follow-up, not in this change

`insecure_agent_comms` tags findings MCP-T13, which the vendored taxonomy
titles "Audit Log Evasion", so today they report as MCP08. The check-name
override above fixes the Agentic view only. Retagging is a shipped
`taxonomy_id` change and gets its own commit and CHANGELOG entry.
