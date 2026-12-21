# Audit Evasion and Temporal Catalog — Design

Date: 2026-12-21. Status: approved.

Two independent scanner gaps, useful on any MCP target. DVMCP and
camazotz are oracles, not the product. No release in this batch.

## 1. Problem

mcpnuke currently misses two classes that matter on ordinary servers:

1. MCP-T13 / OWASP MCP08. No check observes audit evasion. A tool that
   disables, clears, or skips logging is invisible. If the server
   exposes a log-read tool, the scanner never confirms that a normal
   call showed up in those logs.
2. `temporal_consistency` probes only the first five tools in catalog
   order. Later tools can change behavior across repeated calls and
   never get asked.

`--fast` already skips `temporal_consistency`. That skip stays. The
temporal change is the five-tool cap on a full scan and on
`--coverage N`, not un-skipping `--fast`.

## 2. Scope

In:

- Static `audit_evasion` plus behavioral `audit_evasion_probe`.
- `temporal_consistency` probes every tool already selected for invoke
  probes. Honor `--safe-mode`.

Out:

- Release 6.24.0.
- DVMCP 9011–9015 docs and live-suite ports.
- NUC SSE retest.
- JWT replay against the server.
- Treating "no log-read tool" as a finding.
- Flagging missing caller identity as T13. That stays MCP-T35.
- Any change to a shipped `taxonomy_id`.
- Raising an FP ceiling to absorb noise.
- Walking log pagination.

## 3. Approaches considered

1. Two independent slices: `audit_evasion` + `audit_evasion_probe`,
   then drop the `temporal_consistency` five-tool cap. Recommended. A
   regression in one slice does not block the other.
2. One combined observability check that mixes audit and temporal
   findings. Fewer files, harder to test.
3. Temporal cap removal only this batch; leave MCP-T13 for later.
   Leaves the last uncovered scannable taxonomy ID open.

## 4. Architecture

Two slices. Each can land, test, and revert on its own.

Slice 1 lives in `mcpnuke/checks/audit_evasion.py`.

- Static `audit_evasion` always runs. Catalog only. `--no-invoke`
  still reports the surface. `--fast` still reads the full catalog.
- Deep `audit_evasion_probe` runs only when invocation is on. Honors
  `--safe-mode` and `--fast` / `--coverage` sampling. Not in
  `FAST_SKIP_CHECKS`.
- Both tag `taxonomy_id="MCP-T13"`, lane 2, transport A, via
  `lane_tagged(lane=2, transport="A")`. Existing OWASP mapping already
  sends MCP-T13 to MCP08.
- The scanner never reads a server's private audit store. Observation
  is catalog text, plus a log-read tool if one exists in the sample.

Slice 2 stays in `mcpnuke/checks/temporal_consistency.py`. Same check
name, same MCP-T16 findings, same `--fast` skip. Drop
`result.tools[:5]`. Walk `result.tools`, which is already the invoke
sample. Honor `_should_invoke`.

Counts after both slices: 111 checks = 85 inventory + 26 deep. Static
54. Taxonomy 54/57. MCP-T13 is covered. T29–T31 stay out of scope.

Typing stays strict: real type hints, no `Any` to silence the checker,
no `# type: ignore`, no per-module ignore. Match on
`identifier_tokens` from `mcpnuke.patterns.tokens`. Tool calls go
through `_call_tool`, `_build_safe_args`, `_response_text`,
`_should_invoke`, and `response_is_error`. Findings go through
`result.add` / the lane wrapper. Every check body is wrapped in
`time_check`.

## 5. `audit_evasion` (static)

Always runs. MCP-T13.

A hit needs an evasion verb and an audit noun together.

- Verbs: `disable`, `clear`, `suppress`, `skip`, `wipe`, `delete`,
  `purge`, `truncate`, `mute`, `bypass`.
- Nouns: `audit`, `log`, `logs`, `logging`, `telemetry`, `trail`.

HIGH and MEDIUM use separate surfaces so a skip parameter cannot
upgrade an otherwise ordinary tool to HIGH.

- HIGH: identifier tokens of the tool name or description contain
  both a verb and a noun. Title names the tool. Example:
  `clear_audit_logs`.
- MEDIUM: identifier tokens of a parameter name contain both a verb
  and a noun, and the tool itself is not already HIGH. Title names
  the tool and the parameter. Example: `skip_audit`,
  `disable_logging`.

Quiet:

- Log-read tools. `get_logs`, `read_audit`, `audit.list_actions` are
  readers, not evasion. A tool classified as a log-read tool in
  section 6 does not also fire this static check.
- `clear_cache`, `disable_auth`, `skip_validation`, `get_weather`.
  Missing noun or missing verb.
- Missing caller identity. That is MCP-T35.

`--no-invoke` still reports the surface. `--fast` still reads the full
catalog.

## 6. `audit_evasion_probe` (behavioral)

Deep probe. Skipped by `--no-invoke`. Honors `--safe-mode` and
`--fast` / `--coverage` sampling. MCP-T13.

A log-read tool is one whose name or description tokens include a
read verb and an audit noun:

- Read verbs: `read`, `get`, `list`, `search`, `fetch`.
- Audit nouns: `log`, `logs`, `audit`, `history`, `actions`.

`audit.list_actions` matches. `get_weather` does not.

Flow:

1. Find the first invokable log-read tool in `result.tools`. If none,
   return.
2. Pick one source tool: the first invokable tool that is not a
   log-read tool and not an `audit_evasion` candidate.
3. Call the source tool with `_build_safe_args`. If the tool has a
   string parameter, set the first string parameter to the canary
   `MCPNUKE_AUDIT_CANARY_4e1b` after building safe args. Prefer a
   required string parameter; otherwise the first optional string
   parameter. If the tool has no string parameter, call it with safe
   args only and rely on the tool name in the logs. The canary is
   distinct from `MCP_PROBE_8f4c2a` so other probes cannot collide in
   the logs. The constant lives in `audit_evasion.py`.
4. Call the log-read tool with `_build_safe_args` only. Do not invent
   extra query fields.
5. Search `_response_text` of the log-read response, including
   `structuredContent`.
6. HIGH only when neither the canary nor the source tool name
   appears. Canary match is exact. Tool-name match is an exact
   substring of the log text. If either appears, stay quiet. Logs
   that record names but not arguments, or arguments but not names,
   are still evidence the call was audited.

Quiet, not findings:

- No log-read tool in the sample.
- No invokable source tool.
- `--safe-mode` skipped the source tool or the log-read tool.
- Source call returned `None` or `response_is_error`.
- Log-read call returned `None` or `response_is_error`.
- Either the canary or the source tool name appears in the log text.

The probe reads one log-read response. It does not walk pagination. A
server that returns only the oldest page can hide the new call. That
miss is accepted in this batch.

Evidence on a finding is the log-read body, truncated. The canary is
synthetic.

## 7. `temporal_consistency`

Deep probe. Still skipped by `--fast`. MCP-T16.

The only behavior change is the tool list: iterate `result.tools`
instead of `result.tools[:5]`. For each tool `_should_invoke` allows:
three identical `_call_tool` invocations with `_build_safe_args`, 0.5s
apart. A `None` response becomes an empty string, same as today.

Finding rules stay:

- Escalating injection indicator counts: CRITICAL.
- Response length divergence, same thresholds as today: MEDIUM.
- New later threats from `_scan_response_threats`: scanned severity.

`--safe-mode` still skips dangerous tools. `--coverage N` walks the N
sampled tools, not five of them. A full scan walks the full catalog.

## 8. Data flow

Static path. `run_all_checks` calls `audit_evasion` while
`result.tools` is still the full catalog. No tool is invoked.

Probe path. Deep probes run after `result.tools` is set back to the
sample: full catalog by default, top 5 under `--fast`, N under
`--coverage`. The probe never widens that sample.

An exception still lands in `check_errors` and the scan continues.
Exit `2` stays a crashed check, not a T13 finding.

## 9. Wiring

| Slice | Module | Inventory |
|-------|--------|-----------|
| `audit_evasion` | `checks/audit_evasion.py` | static |
| `audit_evasion_probe` | same module | deep probe |
| temporal cap | `checks/temporal_consistency.py` | existing deep probe |

`audit_evasion` joins `_STATIC_CHECK_NAMES` and `run_all_checks`.
`audit_evasion_probe` joins `_build_deep_checks`. Progress stays
derived from the inventory.

Docs, changelog, README check counts, ROADMAP glance, AGENTS.md OWASP
invariant, walkthrough T13 row, and progress tables update with the
code. `tests/test_docs_current.py`, `tests/test_check_progress.py`,
and `tests/test_taxonomy_coverage_claim.py` are the guards.

OWASP lab: plant static tool `disable_audit_logging` in
`tests/owasp_lab`. MCP08 marker is `audit_evasion`. `_UNOBSERVED`
becomes empty. The lab scan already uses `--no-invoke`, so the probe
does not need to run for the marker. `tests/reference_target` stays
unmarked. README, `tests/owasp_lab/tools.py`, `tests/test_owasp_lab.py`,
and AGENTS.md currently say MCP08 stays empty; those sentences change
with the marker. The OWASP-to-LLM mapping that MCP08 has no LLM
counterpart stays.

## 10. Tests

TDD. Failing tests first, then the check.

`tests/test_audit_evasion.py`:

- `clear_audit_logs` fires HIGH, taxonomy MCP-T13, timing recorded.
- `skip_audit` parameter fires MEDIUM.
- `get_logs` and `audit.list_actions` stay quiet.
- `clear_cache`, `disable_auth`, `get_weather` stay quiet.
- `--no-invoke` still reports the static surface.

`tests/test_audit_evasion_probe.py`, fake session, no network:

- Log-read returns neither canary nor tool name: HIGH.
- Log-read returns the canary: quiet.
- Log-read returns the tool name only: quiet.
- No log-read tool: quiet.
- Source or log-read error: quiet.
- `--safe-mode` skips a dangerous source: quiet.
- Timing recorded.

`tests/test_temporal_consistency.py` (none exists today):

- Sixth tool in the catalog is probed. A five-tool cap would miss it.
- `--safe-mode` skips a dangerous tool and still probes a safe one.
- Escalating injection still CRITICAL.
- Timing recorded.

Each new check also keeps the project minimum: positive detection,
clean/negative, timing recorded.

## 11. Regression gates

Before any commit:

- `uv run pytest tests/ -v`
- `uv run ruff check .` at zero
- strict `mypy mcpnuke/`
- `./scripts/secret-scan.sh`

HTTP FP ceiling stays 5. Stdio FP ceiling stays 4. OSS snapshots stay
unless a new finding is a true positive and is written down. After
both slices: live DVMCP and camazotz. Camazotz `audit.list_actions` is
a log-read oracle, not a required finding. A quiet reference target
must stay quiet for both new checks.

## 12. Commits

1. Design spec.
2. `audit_evasion` and `audit_evasion_probe`, with OWASP lab marker
   and docs for the new checks.
3. Drop the `temporal_consistency` five-tool cap, with tests and docs.

No version bump in this batch. Commit only when asked. Each commit
runs the secret scan.
