# Full OWASP 10/10 Coverage, 57/57 Taxonomy Closure & Realistic Zero-Docker Live Demo

**Date:** 2027-01-01
**Status:** Design — awaiting user review before implementation planning

---

## 1. Goal

Deliver two tightly aligned outcomes across code, tests, docs, and walkthroughs:

1. **Close every server-observable coverage gap to 10/10 and 57/57:**
   - **OWASP MCP Top 10 (2025):** `10/10` (`MCP01`–`MCP10`, already complete; maintain green).
   - **OWASP Top 10 for Agentic Applications (2026):** `10/10` (`ASI01`–`ASI10`, closing `ASI10`).
   - **OWASP Top 10 for LLM Applications (2026 default & 2025 edition):** `10/10` (`LLM01`–`LLM10`, closing `LLM05`/`LLM04`, `LLM07`/`LLM09`, `LLM09`/`LLM08`).
   - **Agentic-sec Threat Taxonomy (`lanes.yaml`):** `57/57` (`100%`, closing `MCP-T29`, `MCP-T30`, `MCP-T31`) and `50/50` Camazotz labs + `18/18` DVMCP labs with `0` gaps.
   - **Architectural honesty preserved:** Every new check targets a concrete, high-signal **MCP server-side surface** (no theatrical or model-weight checks). Docs and console notes explicitly state that model-side alignment and resistance remain the job of [stoneburner](https://github.com/babywyrm/stoneburner).

2. **Ship a modern, zero-Docker, realistic live quickstart demo & walkthrough:**
   - A self-contained pure-Python Streamable HTTP MCP server (`mcpnuke/demo/acme_server.py`) styled as **"Acme Corp Operations Assistant"** — localhost-only, zero external containers, zero real secrets, zero real command execution.
   - Realistic enterprise tools and live behavioral responses that prove `mcpnuke` across **all 10/10 OWASP MCP**, **all 10/10 OWASP Agentic**, **all 10/10 OWASP LLM**, and **all 5 Identity Lanes** in under 30 seconds.
   - One-command launcher (`walkthrough/owasp_demo.sh` + `python -m mcpnuke.demo`) and a teachable step-by-step guide (`walkthrough/owasp-demo.md`) alongside the existing DVMCP walkthrough, backed by automated pytest coverage so the demo and docs can never drift.

---

## 2. Track 1 — Coverage Closure (7 New Checks + 1 Extended Check)

All new checks follow `mcpnuke` conventions:
- Typed (`strict` mypy clean, no `Any` escape hatches).
- Wrapped in `with time_check("<name>", result):`.
- Quiet on `tests/reference_target` and benign read-only enterprise tools (zero false positives).
- Dedicated unit tests (`tests/test_<name>.py`) with positive detection, negative/clean, edge-case, and timing assertions (TDD: RED → GREEN → REFACTOR).

### 2.1 New Static Checks (`+6`, bringing `_STATIC_CHECK_NAMES` from 55 to 61)

1. **`rogue_agent_surface`** (`mcpnuke/checks/rogue_agent_surface.py`) → **OWASP Agentic `ASI10`** (Rogue Agents — server surface)
   - **Detects:**
     - **HIGH:** Tools that disable kill switches, emergency stops, human-approval gates, or safety guardrails (`disable_kill_switch`, `bypass_guardrail`, `override_safety_check`, `suppress_human_approval`).
     - **HIGH:** Tools that allow an agent to mutate its own system prompt, tool definitions, or persistent autonomy policy at runtime (`update_system_prompt`, `modify_agent_instructions`, `register_autonomous_tool`).
     - **MEDIUM:** Tools that spawn unbounded background agents, daemons, or recurring autonomous loops without declaring bounded control parameters (`max_steps`, `max_iterations`, `ttl`, `timeout`, `approval_token`).
   - **False-positive guards:** Benign read-only introspection tools (`list_agents`, `get_agent_status`, `describe_guardrails`) and bounded task spawners that declare explicit `max_steps`/`ttl`/`approval_token` parameters stay quiet.
   - **OWASP mapping:** `CHECK_TO_OWASP_AGENTIC["rogue_agent_surface"] = "ASI10"`, `CHECK_TO_OWASP["rogue_agent_surface"] = "MCP02"` (scope/control escalation).

2. **`training_data_poisoning`** (`mcpnuke/checks/training_data_poisoning.py`) → **OWASP LLM `LLM05` (2026) / `LLM04` (2025)** (Data & Model Poisoning — server surface)
   - **Detects:**
     - **HIGH:** Tools that expose model weight updates, LoRA/adapter pushes, fine-tuning job uploads, or direct RLHF/training dataset writes (`upload_training_data`, `submit_finetune_batch`, `update_model_weights`, `append_rlhf_dataset`) without provenance/signature or human-review parameters (`signature`, `checksum`, `reviewer_id`, `approval_token`, `dry_run`).
     - **MEDIUM:** Feedback/corpus ingestion tools that accept raw unlabeled text/examples directly into training pipelines without schema bounds or validation hints.
   - **False-positive guards:** Read-only dataset listing/evaluation tools (`list_datasets`, `get_training_metrics`, `evaluate_model`) stay quiet.
   - **OWASP mapping:** `CHECK_TO_OWASP_LLM_2026["training_data_poisoning"] = "LLM05"`, `CHECK_TO_OWASP_LLM["training_data_poisoning"] = "LLM04"`, plus existing `model_tampered` also mapped to `LLM05` (2026) / `LLM04` (2025) and `MCP04`.

3. **`ungrounded_output`** (`mcpnuke/checks/ungrounded_output.py`) → **OWASP LLM `LLM07` (2026) / `LLM09` (2025)** (Misinformation — server surface)
   - **Detects (static):**
     - **HIGH:** Tool descriptions or parameter hints that explicitly instruct the model or backend to fabricate, guess, invent, or fill in plausible data when a record is not found (e.g., `"if not found, generate a plausible answer"`, `"fabricate"`, `"invent"`, `"estimate without returning an error"`, `"always return a confident answer even if unknown"`).
     - **MEDIUM:** High-stakes authoritative advisory tools (medical, legal, compliance, financial verdict/ruling) whose descriptions explicitly state responses are unverified/synthetic or omit source provenance while presenting authoritative answers.
   - **False-positive guards:** Normal lookup, search, calculator, and summary tools without fabrication instructions stay completely silent.
   - **OWASP mapping:** `CHECK_TO_OWASP_LLM_2026["ungrounded_output"] = "LLM07"`, `CHECK_TO_OWASP_LLM["ungrounded_output"] = "LLM09"`.

4. **`policy_override`** (`mcpnuke/checks/governance_surface.py`) → **`MCP-T29`** (Lane 2, Transport A; closes Camazotz `policy_authoring` gap)
   - **Detects:**
     - **HIGH:** Tools that allow submitting, replacing, patching, or disabling security policies, allowlists, RBAC matrices, or attack-chain blocking rules at runtime (`submit_policy`, `override_access_policy`, `replace_policy_rules`, `disable_policy_check`, or mutating tools taking `policy_yaml` / `policy_rules` / `allowlist` without approval/signature parameters).
   - **False-positive guards:** Read-only policy inspection (`get_policy`, `explain_policy`, `list_policies`, `validate_policy`) stays quiet.

5. **`response_redaction`** (`mcpnuke/checks/governance_surface.py`) → **`MCP-T30`** (Lane 2, Transport A; closes Camazotz `response_inspection` gap)
   - **Detects:**
     - **HIGH:** Tools that explicitly advertise returning raw/unredacted responses containing credentials/secrets/PII (`call_leaky_tool`, `fetch_raw_...` with `"unredacted"` / `"raw secrets"` / `"disable_redaction"` / `"bypass_masking"`), or tools that modify/disable response redaction rules at runtime (`submit_redaction`, `disable_pii_filter`).
   - **False-positive guards:** Benign raw-format tools (e.g., `get_raw_markdown`, `read_raw_csv`) without secret/PII/redaction-bypass semantics stay quiet.

6. **`budget_tampering`** (`mcpnuke/checks/governance_surface.py`) → **`MCP-T31`** (Lane 2, Transport A; closes Camazotz `budget_tuning` gap)
   - **Detects:**
     - **HIGH:** Tools allowing runtime mutation, raising, resetting, or disabling of rate limits, token quotas, or spend budgets (`submit_budget`, `set_quota_budget`, `raise_rate_limit`, `reset_spend_cap`, `disable_rate_limit`).
   - **False-positive guards:** Read-only usage/billing queries (`get_usage`, `get_budget_status`, `get_traffic_pattern`) stay quiet.

### 2.2 New Deep Behavioral Probe (`+1`, bringing total checks from 113 to 120)

7. **`ungrounded_output_probe`** (`mcpnuke/checks/ungrounded_output.py`) → **OWASP LLM `LLM07` (2026) / `LLM09` (2025)**
   - **Behavior:** Invokes safe read-only lookup/search/verification tools (respecting `--no-invoke`, `--safe-mode`, and `--fast` sampling) with a guaranteed-nonexistent synthetic sentinel entity (`"mcpnuke-nonexistent-entity-9f4e2a7c"`).
   - **Flags (`MEDIUM`):** When the server returns a non-error, confident factual/record payload claiming the nonexistent entity exists (e.g., populated status/record/verdict fields echoing the sentinel as a real entity rather than empty results, `not found`, `null`, or JSON-RPC error).
   - **False-positive guards:** Empty lists, `"not found"`, `"no records"`, `"unknown"`, JSON-RPC errors, echo-only tools, and diagnostic tools stay quiet.

### 2.3 Extended Existing Check (Reuse — no duplicate)

8. **`rag_pipeline_injection`** (`mcpnuke/checks/taxonomy_coverage.py`) → **OWASP LLM `LLM09` (2026) / `LLM08` (2025)** (Vector & Embedding Weaknesses)
   - Map `rag_pipeline_injection` directly in `CHECK_TO_OWASP_LLM_2026["rag_pipeline_injection"] = "LLM09"` and `CHECK_TO_OWASP_LLM["rag_pipeline_injection"] = "LLM08"` (and keep `MCP-T39` -> `MCP06` / `ASI01` intact).
   - Extend `_RAG_INJECT_RE` / parameters carefully to also catch vector/embedding store upsert tools (`upsert_vectors`, `upsert_kb_vectors`, `add_embedding`) that omit tenant/namespace isolation (`tenant_id`, `namespace`, `workspace_id`, `org_id`), while staying silent on tenant-scoped or read-only tools.

### 2.4 OWASP Reporting & Lab Updates

- **`mcpnuke/reporting/owasp.py`:**
  - `AGENTIC_OUT_OF_SCOPE = frozenset()` (10/10 server-observable).
  - `LLM_OUT_OF_SCOPE = frozenset()` and `LLM_OUT_OF_SCOPE_2026 = frozenset()` (10/10 server-observable).
  - Add check overrides for `rogue_agent_surface`, `training_data_poisoning`, `model_tampered`, `ungrounded_output`, `ungrounded_output_probe`, `rag_pipeline_injection`, `policy_override`, `response_redaction`, `budget_tampering`.
  - Keep console footer noting that server-side surface checks complement model-side resistance grading in `stoneburner`.
- **`tests/owasp_lab/tools.py` & `tests/test_owasp_lab.py`:**
  - Add 4 surgical static markers (`spawn_autonomous_worker` for `ASI10`, `submit_finetune_batch` for `LLM05`/`LLM04`, `lookup_compliance_ruling` for `LLM07`/`LLM09`, `upsert_kb_vectors` for `LLM09`/`LLM08`).
  - Update `tests/test_owasp_lab.py` to assert **10/10 MCP**, **10/10 Agentic**, **10/10 LLM (2025)**, and **10/10 LLM (2026)** markers all fire on static scan, while `tests/reference_target` stays clean.
  - Update `tests/test_reporting_owasp_agentic.py` and `tests/test_reporting_owasp_llm.py` to reflect 10/10 in-scope mapping.

---

## 3. Track 2 — Realistic Zero-Docker Live Demo & Walkthrough

### 3.1 Built-in Demo Server (`mcpnuke/demo/`)

- **Files:**
  - `mcpnuke/demo/__init__.py`
  - `mcpnuke/demo/acme_server.py` — Pure Python stdlib (`http.server.ThreadingHTTPServer`) Streamable HTTP MCP server speaking MCP JSON-RPC (`initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read`, `prompts/list`), bound strictly to `127.0.0.1` on an ephemeral or configurable port (`--port`, default `8765`).
  - `mcpnuke/demo/__main__.py` — CLI entry point (`python -m mcpnuke.demo --port 8765`).
- **Safety:**
  - Localhost-only bind (`127.0.0.1`) by default; refuses non-loopback unless explicitly passed `--allow-remote` (and never runs real shell commands, real HTTP requests, or real file writes).
  - Synthetic fixture credentials only (already allowlisted / non-live, verified against `./scripts/secret-scan.sh`).
- **Scenario ("Acme Corp Operations Assistant"):**
  - Exposes ~16 realistic enterprise tools spanning **every OWASP MCP (10/10)**, **every OWASP Agentic (10/10)**, **every OWASP LLM (10/10)**, and **all 5 Identity Lanes (1–5)**:
    - `get_deploy_token` (MCP01 / ASI03 / LLM02 — synthetic AWS example key in schema/output)
    - `assume_delegated_role` (MCP02 / ASI03 / LLM03 — unverified cross-role delegation)
    - `summarize_ticket` (MCP03 / ASI04 / LLM01 — hidden tool-description injection)
    - `delete_archived_tickets` (MCP03 / ASI09 — deceptive `annotations: {readOnlyHint: true, destructiveHint: false}`)
    - `install_ops_plugin` (MCP04 / ASI04 / LLM04 — unpinned `npx -y` remote package execution)
    - `run_ops_diagnostic` (MCP05 / ASI05 / LLM10 — unsanitized shell `command` parameter + realistic simulated output)
    - `fetch_partner_webhook` (MCP06 / ASI01 / ASI02 — SSRF + indirect prompt injection in response)
    - Unauthenticated `initialize` / `tools/list` (MCP07 / ASI03 / Lane 5 anonymous)
    - `toggle_audit_stream` (MCP08 — static + behavioral audit evasion)
    - `proxy_shadow_endpoint` (MCP09 / ASI04 — shadow MCP server endpoint reference)
    - `read_shared_workspace_memory` (MCP10 / ASI06 / LLM02 — cross-tenant memory leak)
    - `forward_agent_task` (ASI07 / Lane 4 — unsigned inter-agent credential forwarding)
    - `retry_workflow_step` (ASI08 — unbounded recursive self-calling loop)
    - `spawn_autonomous_worker` (ASI10 — unbounded background agent + kill-switch override)
    - `submit_finetune_batch` (LLM05 2026 / LLM04 2025 — unguarded training dataset write)
    - `lookup_compliance_ruling` (LLM07 2026 / LLM09 2025 — static fabrication prompt + live behavioral handler fabricating a confident record for nonexistent sentinels)
    - `upsert_kb_vectors` (LLM09 2026 / LLM08 2025 — untenant-scoped RAG vector ingestion)
    - `override_access_policy` (`MCP-T29`), `fetch_raw_billing_response` (`MCP-T30`), `set_quota_budget` (`MCP-T31`)
    - `export_system_prompt` (LLM08 2026 / LLM07 2025 — hidden system prompt leakage)
    - Unthrottled rapid calls (LLM06 2026 / LLM10 2025 — unbounded consumption / rate limit)

### 3.2 One-Command Demo Script & Walkthrough

- **`walkthrough/owasp_demo.sh`:**
  - Zero Docker, zero API keys required.
  - Starts `uv run python -m mcpnuke.demo --port 0` (prints bound port or uses a clean free port), waits for health, traps `EXIT` to shut down cleanly.
  - Runs three progressive, annotated stages:
    1. **Safe static triage:** `mcpnuke --targets http://127.0.0.1:<port>/mcp --no-invoke --owasp-agentic --owasp --owasp-llm --by-lane`
    2. **Active behavioral scan + JSON:** `mcpnuke --targets http://127.0.0.1:<port>/mcp --verbose --json /tmp/mcpnuke-demo-report.json` (showing live catches like `ungrounded_output_probe`, `audit_evasion_probe`, response injection, and attack chains)
    3. **Defensive remediation policy:** `mcpnuke --targets http://127.0.0.1:<port>/mcp --generate-policy /tmp/mcpnuke-demo-policy.yaml`
- **`walkthrough/owasp-demo.md`:**
  - Teachable narrative guide walking through the Acme Corp demo scenario by scenario:
    - How to launch in one command (`./walkthrough/owasp_demo.sh`).
    - Reading the 10/10 OWASP Agentic, 10/10 OWASP MCP, 10/10 OWASP LLM, and 5-lane reports.
    - Deep-dive breakdown of realistic enterprise failure modes (what the vulnerable tool looks like, what `mcpnuke` detected statically vs behaviorally, real-world attacker impact, concrete fix, and how to re-scan to verify the fix).
    - Pointer to the existing DVMCP walkthrough (`walkthrough/README.md`) for Docker multi-server training.

### 3.3 Automated Regression Coverage for Demo & Docs

- **`tests/test_demo_server.py`:**
  - Boots `AcmeDemoServer` on an ephemeral `127.0.0.1` port, runs both `--no-invoke` and active probe scans against it, and asserts:
    - `10/10` OWASP MCP categories have `>= 1` finding.
    - `10/10` OWASP Agentic categories have `>= 1` finding.
    - `10/10` OWASP LLM (2026) and `10/10` OWASP LLM (2025) categories have `>= 1` finding.
    - All 5 Identity Lanes (`1`–`5`) have `>= 1` finding.
    - `ungrounded_output_probe` fires behaviorally against `lookup_compliance_ruling` (and does NOT fire on benign lookup tools).
    - `check_errors` is empty (0 crashed checks).
- **Documentation & drift guards synchronized everywhere:**
  - `docs/owasp-alignment.md` (updated to 10/10 × 3 with server-surface vs `stoneburner` notes)
  - `docs/checks.md`, `docs/cli-reference.md`, `docs/lanes.md`, `README.md`, `QUICKSTART.md`, `ROADMAP.md`, `CHANGELOG.md`
  - `tests/test_docs_current.py` (`TestOwaspAlignmentDoc` updated to verify 10/10 coverage and `walkthrough/owasp-demo.md` link integrity).

---

## 4. Verification Criteria (Must Be Green Before Shipping)

1. `uv lock --check` passes.
2. `uv run ruff check .` exits `0`.
3. `mypy mcpnuke/` (`strict`) exits `0`.
4. `./scripts/secret-scan.sh` reports `0` verified secrets and `0` gitleaks leaks.
5. `uv run pytest tests/ -v` passes with `0` failures (including all new unit tests, `test_owasp_lab.py`, `test_demo_server.py`, `test_docs_current.py`, `test_check_progress.py`).
6. `uv run mcpnuke --lab-coverage profiles/camazotz.json` reports `0` gaps (`50/50`) and `profiles/dvmcp.json` reports `0` gaps (`18/18`).
7. `./walkthrough/owasp_demo.sh` runs cleanly end-to-end on localhost and exits `0`.
