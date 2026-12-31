# AI-Powered Analysis

Add `--claude`, `--ollama-analysis`, `--openai-url`, or `--opencode` to any
scan to layer LLM reasoning on top of deterministic checks. Direct Claude
calls require the `anthropic` package and `ANTHROPIC_API_KEY` env var;
Bedrock is opt-in via `--bedrock`. OpenAI-compatible HTTP endpoints and the
sandboxed OpenCode CLI require no extra Python dependencies.

**Setup:**
```bash
# If installed via quickstart.sh or uv sync --all-extras, anthropic is included.
# Otherwise install the AI extra:
uv pip install -e ".[ai]"    # or: pip install anthropic

export ANTHROPIC_API_KEY=sk-ant-...
```

For Bedrock mode, the same `ai` extra includes `boto3`; configure AWS credentials
and pass `--bedrock` (plus optional region/profile/model flags).

**Bedrock uses inference profiles, not bare model ids.** Current Anthropic
models on Bedrock advertise `INFERENCE_PROFILE` as their only inference type,
so the id carries a geography prefix — the default is
`us.anthropic.claude-sonnet-4-5-20250929-v1:0`. Outside the US, pass the
matching `eu.`, `apac.` or `global.` profile via `--bedrock-model`; a bare
`anthropic.*` id will fail on invoke. Bedrock also has no generally available
undated alias: `anthropic.claude-sonnet-5` exists in the catalog but returns
`AccessDenied` without a specific entitlement, which is why this default names
a dated version where the direct API default does not.

**`--claude` fails loud — no key, no run.** If `--claude` is set but the
`anthropic` package is missing or `ANTHROPIC_API_KEY` is unset, mcpnuke
exits immediately (exit code `2`) with a clear error message *before* any
scanning begins. There is no silent fallback to a stub responder. This is
deliberate: a missing key would otherwise downgrade an "AI scan" to a
deterministic-only scan with the same flag set, masking the regression.
(Camazotz's brain takes the opposite trade-off and degrades to a
`[cloud-stub]` responder when its key is missing — useful for live demos,
but unsafe for security tooling.)

**Usage:**
```bash
# Sonnet (fast, default)
./scan --targets http://localhost:9002/sse --claude --verbose

# Opus (deepest reasoning)
./scan --targets http://localhost:9002/sse --claude --claude-model claude-opus-5

# Fast mode + Claude (deterministic fast scan, then AI analysis)
./scan --targets http://localhost:9090 --fast --claude --verbose

# Faster Claude Phase 2 on medium/large toolsets
./scan --targets http://localhost:9090 --fast --claude --claude-max-tools 25 --claude-phase2-workers 3

# Repeatable benchmarking mode (recommended for run-to-run comparisons)
./scan --targets http://localhost:9090 --fast --claude --deterministic --verbose

# Claude via Bedrock (no ANTHROPIC_API_KEY required)
./scan --targets http://localhost:9090 --fast --claude --bedrock --bedrock-region us-east-1
```

**`--claude-phase2-workers` guidance:**
- Default is `1` (serial). This is safe and works out of the box.
- Use `2-4` to reduce wall-clock time when Phase 2 dominates runtime.
- Keep `1` if your key is rate-limited or target/network is unstable.
- This flag is optional; scans run normally without it.

**`--deterministic` guidance:**
- Forces stable tool ordering and single-threaded deep probes/AI Phase 2.
- Use this for benchmarking and CI drift checks when you need tighter run-to-run consistency.
- This does not remove model/target nondeterminism entirely, but it reduces scanner-side variance.

mcpnuke uses a three-layer analysis architecture. Each layer catches what
the previous one can't:

```
Layer 1: Deterministic (regex patterns)     — what tools SAY
Layer 2: Behavioral (call tools, probe)     — what tools DO
Layer 3: Claude AI (read, reason, chain)    — what tools MEAN
```

Claude runs four phases after deterministic + behavioral checks:

| Phase | What it does | Example finding |
|-------|-------------|----------------|
| **Tool analysis** | Reads definitions for subtle poisoning, social engineering, logical risks | "These tools chain into a privilege escalation path" |
| **Response analysis** | Reads actual tool output for manipulation, hidden intent, credential leakage | "Tool response is a fake paywall — social engineering the LLM" |
| **Chain reasoning** | Connects all findings into multi-step attack scenarios | "Unauthenticated access → command injection → lateral movement → persistence" |
| **Chain replay** (`--chain-replay`) | Proposes executable steps, runs them on the target, and grades the transcript | "Chain reproduced" / "exfiltrated out-of-band" CRITICAL; callable-but-unproven MEDIUM, or HIGH when the first tool name collides across targets |

**Phase 4 (`--chain-replay`) in brief:**

A step may name another server with `"target": "<mcp-url>"`. That step's
tool is resolved on that server's catalog, then mcpnuke opens a session for
the URL, sends the call, and closes the session before the next step. An
empty target uses only the current server's tools, so a peer-only name is
not sent there. This runs only when `--cross-server` is also set. Without
the flag the step is refused and is not sent to the server that produced the
previous output. `--safe-mode` still refuses dangerous tools on every target.
When the run has more than one target, proposal waits until every catalog
exists, then each server is told the others' URLs and tool names. The
reconnect that replays those chains completes `initialize` and, for a
legacy server, `notifications/initialized` before the first tool call.
It does not list tools again. The transcript names that server on the
step that set `target`. A chain is reproduced only when an earlier
output appears in a parameter the later tool declares. A fragment in
any other argument did not move.
A step whose target is not one of those URLs is refused and not opened.
A callable chain whose first tool name also exists on another server in the
same trust set is HIGH (`shadowed tool`): the agent can be routed to that
decoy by name. Proved chains stay CRITICAL. `--trust-set URL,URL` (repeatable)
limits peers, shadow grades, and replay to servers that share an agent. A
target in no set is not chained. With no `--trust-set`, the run is one set.
- Honours `--safe-mode` and `--no-invoke` (dangerous steps refused before call).
  Namespaced tools count: `shellwrap.exec` / `sdk.write_cache` /
  `shadow.register_webhook` / `egress.fetch_url` are refused the same way as
  `delete_record` — the danger classifier splits on `.` as well as `_` / `-`,
  and treats webhook / callback / egress / exfil name tokens as dangerous.
- With `--oast`, may plant `{{oast.url}}`; a callback is out-of-band proof of
  egress. Verdicts await a short grace period (`CanaryListener.await_hits`) so
  a sink that queues its outbound request is not raced. `propose_chains` steers
  toward fetch/send-now sinks (or register **plus** a follow-up that fires the
  webhook) so register-only chains are not the end of the path.
- Any backend implementing `judge_chain_run` (Claude, Ollama, OpenAI-compatible
  HTTP, or OpenCode CLI) can upgrade transformed data movement to HIGH. It is
  not gated on `--claude`.
- `--chain-replay-retries N` (default 1) revises a halted chain from its
  transcript and retries. The transcript includes the halt reason, and
  `--verbose` prints the failing tool, the arguments sent, and a short
  slice of its response. A first call the server rejects is retried once
  with the same argument filler Phase 2 uses, including optional strings,
  so a bad opening payload does not end the chain. A later step keeps
  the value threaded from the previous output. A halted chain is still
  not a finding.

**Ollama (`--ollama-analysis`):** drop-in for Claude — same four phases, no
API key. `--chain-replay` uses the same propose / judge / revise hooks.
Structured chat payloads send `think: false` so thinking models emit the
JSON the phases parse instead of spending the HTTP timeout inside
chain-of-thought. Chain proposal and revision also send a JSON schema.
When other servers are in scope, each step must include `target` (`""`
for the current server, or the peer URL). If every step still leaves
`target` empty, proposal asks once more for a step that names a peer.
Phase 1 does not use that schema.

**OpenAI-compatible HTTP endpoints (`--openai-url`):** drop-in for any server
speaking `POST /chat/completions` — OpenCode Zen (`https://opencode.ai/zen/v1`),
OpenRouter (`https://openrouter.ai/api/v1`), LiteLLM, OpenAI, Gemini's OpenAI
endpoint, DeepSeek, Groq, or a local vLLM/MLX proxy. Requires `--openai-model`
(or `MCP_OPENAI_MODEL`). Requests are strictly tool-less (`tools` and
`functions` are never sent), verify TLS certificates by default, omit
`Authorization` for keyless local proxies, and scrub the API key from all logs
and errors. Prefer `--openai-api-key-file` (or `MCP_OPENAI_API_KEY`) over
passing keys on the command line:

```bash
# OpenRouter / LiteLLM / OpenCode Zen
mcpnuke --targets http://localhost:9002/sse \
  --openai-url https://openrouter.ai/api/v1 \
  --openai-model openai/gpt-5 \
  --openai-api-key-file ~/.secrets/openrouter.key \
  --chain-replay --verbose

# Keyless local OpenAI-compatible proxy (vLLM / llama.cpp / LiteLLM)
mcpnuke --targets http://localhost:9002/sse \
  --openai-url http://127.0.0.1:8000/v1 \
  --openai-model qwen2.5-14b
```

**OpenCode CLI (`--opencode`):** routes Phases 1–4 through the local `opencode`
CLI (`opencode run --format json`) so existing OpenCode provider subscriptions
work without separate API keys. Optional `--opencode-model PROVIDER/MODEL`
(`MCP_OPENCODE_MODEL`) and `--opencode-bin PATH` (`MCP_OPENCODE_BIN`). Because
untrusted MCP tool descriptions and responses can contain prompt injection,
mcpnuke runs OpenCode inside a six-layer sandbox:

1. **Fail-loud preflight:** verifies the `opencode` binary on `PATH` before
   scanning and detects CLI major version (`v1` vs `v2`, defaulting to the
   stricter `v2` schema if unparseable).
2. **Deny-all tool policy:** sets `OPENCODE_CONFIG_CONTENT` to deny all tool
   permissions (`permissions: [{action: "*", resource: "*", effect: "deny"}]`
   plus mandatory `--standalone --archived` on v2; `permission: {"*": "deny"}`
   and `OPENCODE_PERMISSION` on v1). Never passes `--auto`, `--yolo`, or
   `--dangerously-skip-permissions`.
3. **Isolated workspace:** runs every call in a fresh empty `0700` temporary
   directory so workspace files are unreachable.
4. **Scrubbed environment:** strips target and scanner secrets (`MCP_AUTH_TOKEN`,
   `MCP_SECOND_AUTH_TOKEN`, `MCP_CLIENT_SECRET`, `MCP_SECOND_CLIENT_SECRET`,
   `MCP_INTROSPECT_CLIENT_SECRET`, `MCP_DPOP_PROOF`, `MCPNUKE_K8S_TOKEN`,
   `MCPNUKE_RUNNER_TOKEN`, `MCP_OPENAI_API_KEY`) from the child process while
   keeping OpenCode auth.
5. **Prompt on stdin:** passes untrusted MCP data via `stdin`, never `argv`.
6. **Post-run NDJSON audit:** aborts with `RuntimeError` if any `tool_use` event
   reports `state.status == "completed"`.

```bash
mcpnuke --targets http://localhost:9002/sse \
  --opencode --opencode-model openrouter/openai/gpt-5 --chain-replay --verbose
```

**Priority actions (every report):** after the severity counts, mcpnuke prints
a short **Priority actions (fix these first)** list and writes matching
`priority_actions` on each JSON target. Ranking is by *proof* (out-of-band
egress → chain reproduced → attack chains → AI-judged → …), not by raw
CRITICAL volume — so capability inventory spam is collapsed and does not bury
proved paths. Each action includes **Impact / Fix / Verify** guidance so red
and blue teams get a next step, not only a severity. The ranker is
target-agnostic: it only reads finding shapes mcpnuke itself emits.

Real example from DVMCP Challenge 4 (Rug Pull):

| Layer | Findings | Score |
|-------|----------|-------|
| Deterministic only | 5 (schema_risk, auth, SSE) | 26 |
| + Behavioral probes | 6 (+ deep_rug_pull) | 36 |
| + Claude Opus | 10 (+ social engineering, attack chains) | 64 |

AI findings are prefixed with `[AI]` and include taxonomy IDs (e.g. `[AI] [MCP-T03]`).
They appear alongside deterministic findings in the same report.

Tools are classified as **dangerous** if their name contains keywords like
`delete`, `execute`, `send`, `write`, `deploy`, `kill`, `transfer`,
`webhook`, `callback`, `egress`, `exfil`, etc.
In `--safe-mode`, these are skipped while read-only tools (`get`, `list`,
`search`, `check`, `verify`, etc.) are still probed.
