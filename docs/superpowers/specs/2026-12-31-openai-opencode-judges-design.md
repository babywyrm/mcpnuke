# OpenAI-Compatible & OpenCode Judge Backends — Design

Date: 2026-12-31. Status: approved.

Two independent, additive LLM judge backends plugging into `mcpnuke`'s
existing `LLMBackend` protocol (`mcpnuke/checks/llm_analysis.py`). Existing
deterministic checks, check counts, FP ceilings, Claude/Bedrock, and Ollama
code paths stay untouched.

## 1. Problem

Today `mcpnuke`'s AI analysis (Phases 1–4, including `--chain-replay` and
`--cross-server`) supports only Anthropic Claude (direct or Bedrock) and
local Ollama. Operators who want to judge MCP targets with:

1. OpenAI-compatible multi-provider endpoints (OpenCode Zen, OpenRouter,
   LiteLLM, OpenAI, Gemini, DeepSeek, Groq, vLLM), or
2. Their existing local OpenCode CLI auth and provider subscriptions

have no supported backend.

## 2. Scope

In:

- Shared `CompletionBackend` base class implementing the 6 `LLMBackend` +
  Phase 4 methods (`analyze_tools`, `analyze_findings`, `analyze_response`,
  `propose_chains`, `judge_chain_run`, `revise_chain`) on top of `_call()`.
- **Slice 1 — OpenAI-compatible HTTP backend (`mcpnuke/core/llm_openai.py`)**:
  `--openai-url`, `--openai-model`, `--openai-api-key`, `--openai-api-key-file`
  (plus `MCP_OPENAI_URL`, `MCP_OPENAI_MODEL`, `MCP_OPENAI_API_KEY`).
- **Slice 2 — Hardened OpenCode CLI backend (`mcpnuke/core/llm_opencode.py`)**:
  `--opencode`, `--opencode-model`, `--opencode-bin`
  (plus `MCP_OPENCODE_MODEL`, `MCP_OPENCODE_BIN`).
- Wiring in `cli.py`, `models.py`, `cli_steps.py`, `scanner.py`,
  `llm_analysis.py`, `core/auth.py` (secret file loader), and docs.

Out:

- Cross-backend ensemble voting (deferred to a follow-up once both backends
  are battle-tested).
- Letting OpenCode act as an interactive MCP client driving tools directly
  (that belongs to `stoneburner` or `mcpnuke --chain-replay`).
- New Python package dependencies (both slices use `httpx` and stdlib only).

## 3. Security Boundaries

### Slice 1 — OpenAI-Compatible HTTP Judge

- Strictly tool-less `POST <base_url>/chat/completions`: `tools` /
  `functions` are never sent.
- TLS verification defaults to `True` (never disabled silently on an
  endpoint receiving an API key).
- API key is optional (keyless local proxies like vLLM/LiteLLM work),
  preferring `--openai-api-key-file` over argv; scrubbed from logs/errors.
- Fail-loud preflight in `_validate_ai_backend`: mutually exclusive with
  `--claude`, `--ollama-analysis`, and `--opencode`; validates URL scheme
  (`http`/`https`) and requires `--openai-model`.

### Slice 2 — Hardened OpenCode CLI Judge

OpenCode is an agent harness with shell/file/network tools. Feeding untrusted
MCP tool metadata or tool responses into an OpenCode session with tools
enabled would create a prompt-injection-to-RCE path on the scanner host.
Every OpenCode invocation enforces all six layers of defense-in-depth:

1. **Fail-loud preflight**: verifies binary exists (`shutil.which`) and
   detects OpenCode major version (`v1` vs `v2`) from `--version` before
   any target is scanned.
2. **Deny-all tool policy**: sets `OPENCODE_CONFIG_CONTENT` to deny `*`:
   - v2.x (`major >= 2`): `{"permissions": [{"action": "*", "resource": "*", "effect": "deny"}]}`
     and passes mandatory `--standalone` + `--archived` so a shared
     background OpenCode daemon cannot bypass the env policy.
   - v1.x (`major < 2`): `{"permission": {"*": "deny"}}` plus
     `OPENCODE_PERMISSION='{"*":"deny"}'`.
   - Never passes `--auto`, `--yolo`, or `--dangerously-skip-permissions`.
3. **Ephemeral empty `cwd`**: runs inside a fresh `0700` temporary directory
   per call so no workspace files, `.env`, or git tree are visible.
4. **Scrubbed subprocess env**: strips scanner/target credential env vars
   (`MCP_AUTH_TOKEN`, `MCP_SECOND_AUTH_TOKEN`, `MCP_CLIENT_SECRET`,
   `MCP_SECOND_CLIENT_SECRET`, `MCP_INTROSPECT_CLIENT_SECRET`,
   `MCPNUKE_K8S_TOKEN`, `MCPNUKE_RUNNER_TOKEN`, `MCP_OPENAI_API_KEY`) while
   preserving OpenCode's own auth/config env.
5. **Prompt on `stdin`, never `argv`**: keeps untrusted target text off
   `ps(1)`, avoids `ARG_MAX`, and prevents leading-dash flag injection.
6. **NDJSON output parser + audit**: parses `--format json` newline-delimited
   events (`type == "text"` coalesced by `part.id`; `type == "error"` raises
   `RuntimeError`) and aborts with a `RuntimeError` if any `tool_use` event
   reports `state.status == "completed"`.

## 4. Architecture & Wiring

- `mcpnuke/core/llm_openai.py`: `CompletionBackend` base class +
  `OpenAICompatBackend`.
- `mcpnuke/core/llm_opencode.py`: `OpenCodeBackend(CompletionBackend)` +
  sandboxed subprocess runner and NDJSON parser.
- `mcpnuke/core/models.py`: add typed `ProbeOpts` keys for both backends.
- `mcpnuke/core/auth.py`: `load_auth_secret_files` loads
  `--openai-api-key-file` when `--openai-api-key` is unset.
- `mcpnuke/cli.py`: add flags to `_add_ai_arguments` (`AI Analysis` group).
- `mcpnuke/cli_steps.py`: enforce single-AI-backend mutual exclusion and
  preflight checks in `_validate_ai_backend`; thread into `_base_probe_opts`
  and `_print_scan_panel`.
- `mcpnuke/scanner.py` & `mcpnuke/checks/llm_analysis.py`: route
  `_run_ai_analysis` and `replay_cross_server` to the selected backend.

## 5. Verification

- Dedicated TDD suites: `tests/test_llm_openai.py` and
  `tests/test_llm_opencode.py` (including every sandbox invariant, version
  detection, NDJSON parsing, and abort-on-tool-execution tests).
- Regenerated `docs/cli-reference.md` and updated `docs/ai-analysis.md` +
  `CHANGELOG.md`.
- Full gate green: `uv run pytest tests/ -v`, `uv run ruff check .`,
  strict `mypy mcpnuke/`, `tests/test_docs_current.py`, and
  `./scripts/secret-scan.sh`.
