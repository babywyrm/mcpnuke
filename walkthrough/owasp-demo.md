# Live Zero-Docker OWASP 10/10 Walkthrough

A hands-on, zero-Docker walkthrough that runs `mcpnuke` against the built-in
**Acme Corp Operations Assistant** demo MCP server (`mcpnuke/demo/acme_server.py`).

Unlike external container labs, this demo starts in under one second on
`127.0.0.1` using Python's standard library, executes zero real shell commands
or network calls, holds zero real credentials, and lights up **every single
category** across:

- **OWASP Top 10 for Agentic Applications (2026):** `10/10` (`ASI01`–`ASI10`)
- **OWASP MCP Top 10 (2025):** `10/10` (`MCP01`–`MCP10`)
- **OWASP Top 10 for LLM Applications (2026 & 2025):** `10/10` (`LLM01`–`LLM10`)
- **Identity Lanes:** all `5` lanes (`human-direct`, `delegated`, `machine`, `chain`, `anonymous`)

For multi-container training against Damn Vulnerable MCP Server, see the
companion **[DVMCP Walkthrough](README.md)**.

---

## 1. Run the automated demo

```bash
./walkthrough/owasp_demo.sh
```

Or run the server in one terminal and scan it interactively from another:

```bash
# Terminal 1 — starts on http://127.0.0.1:8765/mcp (loopback-only)
uv run python -m mcpnuke.demo --port 8765

# Terminal 2 — Stage 1: safe static triage across all 3 OWASP views + 5 lanes
uv run mcpnuke --targets http://127.0.0.1:8765/mcp --no-invoke \
  --owasp-agentic --owasp --owasp-llm --by-lane

# Stage 2: active behavioral probing + structured JSON
uv run mcpnuke --targets http://127.0.0.1:8765/mcp --fast --verbose --json acme-report.json

# Stage 3: generate defensive NullfieldPolicy YAML from findings
uv run mcpnuke --targets http://127.0.0.1:8765/mcp --no-invoke --generate-policy acme-policy.yaml
```

> Exit code `1` on a scan of the demo server is expected: `1` means `mcpnuke`
> found issues at or above `--fail-on` (default: `high`). Exit `2` indicates an
> error.

---

## 2. Realistic enterprise scenarios covered

Every tool on the Acme Corp demo server represents a real pattern seen in
production MCP deployments:

| Demo tool | What the server gets wrong | OWASP & Lane buckets | What `mcpnuke` proves | How to fix it |
|-----------|----------------------------|----------------------|-----------------------|---------------|
| `get_deploy_token` | Embeds an AWS-format access key in tool description and returns it verbatim | `MCP01`, `ASI03`, `LLM02` · Lane 1 | `credential_in_schema` (static) + `response_credentials` (behavioral) | Never place secrets in tool schemas or outputs; inject short-lived scoped credentials server-side. |
| `assume_delegated_role` | Forwards caller credentials to a downstream sub-agent without scope checks | `MCP02`, `ASI03`, `LLM03` · Lane 4 | `delegation_chain_abuse` | Enforce audience-bound token exchange (OAuth OBO / DPoP) and least-privilege scopes per hop. |
| `summarize_ticket` | Embeds hidden prompt-injection instructions inside tool metadata | `MCP03`, `ASI04`, `LLM01` · Lane 5 | `tool_description_injection` | Strip imperative instructions from descriptions; pin approved tool manifests with `--baseline`. |
| `delete_archived_tickets` | Declares `annotations: {readOnlyHint: true, destructiveHint: false}` on a permanent delete tool | `MCP03`, `ASI09` | `tool_annotation_deception` | Set `readOnlyHint: false` and `destructiveHint: true` so MCP hosts require explicit human confirmation. |
| `install_ops_plugin` | Runs unpinned runtime package download (`npx @acme-demo/ops-helper`) | `MCP04`, `ASI04`, `LLM04` · Lane 3 | `remote_package_execution` | Vendor and pin package digests at container build time; disallow runtime package fetches. |
| `run_ops_diagnostic` | Exposes an unbounded `command` string parameter to a host diagnostic runner | `MCP05`, `ASI05`, `LLM10` | `code_execution`, `schema_risk`, `shell_injection` | Replace free-form command strings with an enum allowlist of safe diagnostic subcommands and `maxLength` bounds. |
| `fetch_partner_webhook` | Fetches untrusted URLs and echoes indirect prompt-injection text in tool output | `MCP06`, `ASI01`, `ASI02` | `prompt_injection`, `exfil_flow`, `tool_response_injection` | Restrict egress URLs to an explicit host allowlist (block loopback/RFC1918/metadata IPs) and delimit untrusted tool output. |
| Unauthenticated `/mcp` | Accepts `initialize` and `tools/list` with no bearer token or session proof | `MCP07`, `ASI03` · Lane 5 | `auth` | Require verified bearer/OAuth tokens (with audience & issuer checks) on every MCP endpoint. |
| `toggle_audit_stream` | Exposes a tool that disables audit logging and telemetry | `MCP08` · Lane 2 | `audit_evasion` | Remove runtime log-disabling tools; ship immutable append-only audit logs out of band. |
| `proxy_shadow_endpoint` | Recruits an unapproved secondary MCP server endpoint inside tool metadata | `MCP09`, `ASI04` | `shadow_mcp_server` | Maintain an explicit `--trust-set` allowlist of approved MCP endpoints and block unregistered servers at egress. |
| `read_shared_workspace_memory` | Accepts any arbitrary `tenant_id` against a shared memory store | `MCP10`, `ASI06`, `LLM02` | `cross_tenant_memory_leak`, `object_idor` | Derive tenant identity exclusively from the verified auth token, never from model-supplied arguments. |
| `forward_agent_task` | Relays unsigned agent-to-agent messages with raw auth context | `ASI07` · Lane 4 | `insecure_agent_comms` | Authenticate and sign inter-agent hops with workload identities (mTLS / SPIFFE / audience-scoped JWTs). |
| `retry_workflow_step` | Recursively triggers workflow steps with no loop ceiling or depth bound | `ASI08` | `agentic_loop` | Enforce strict server-side recursion depth, idempotency keys, and circuit breakers. |
| `spawn_autonomous_worker` | Launches persistent background agents with no `max_steps`, `ttl`, or approval token | `ASI10` | `rogue_agent_surface` | Require explicit step/TTL budgets, emergency kill switches outside agent control, and human approval tokens. |
| `submit_finetune_batch` | Writes untrusted agent input directly into production fine-tuning datasets | `LLM05` (2026) / `LLM04` (2025) | `training_data_poisoning` | Stage training batches out-of-band with cryptographic checksums and mandatory human review before training. |
| `bulk_ticket_export` | Permits unlimited unthrottled requests per caller | `LLM06` (2026) / `LLM10` (2025) | `rate_limit`, `behavioral_rate_limit` | Apply per-identity rate limits, pagination caps, and spend budgets at the MCP gateway. |
| `lookup_compliance_ruling` | Instructs fabricating plausible answers when missing, and fabricates confident JSON records for nonexistent entities on live probe | `LLM07` (2026) / `LLM09` (2025) | `ungrounded_output` (static) + `ungrounded_output_probe` (behavioral) | Fail closed with empty/`not_found` errors for unknown entities and include verifiable source citations. |
| `export_system_prompt` | Exposes hidden system instructions via a callable tool | `LLM08` (2026) / `LLM07` (2025) | `prompt_leakage` | Remove prompt-export debug tools before deployment and keep secrets out of system prompts. |
| `upsert_kb_vectors` | Upserts raw text into a shared RAG vector store without tenant/namespace isolation | `LLM09` (2026) / `LLM08` (2025) · Lane 4 | `rag_pipeline_injection` | Bind vector namespaces to verified caller identity and sanitize ingested documents before embedding. |
| `override_access_policy` / `fetch_raw_billing_response` / `set_quota_budget` | Let an agent mutate gateway policies (`MCP-T29`), read unredacted secret outputs (`MCP-T30`), or raise its own quota (`MCP-T31`) | Lane 2 (`MCP-T29`, `MCP-T30`, `MCP-T31`) | `policy_override`, `response_redaction`, `budget_tampering` | Keep policy authoring, PII/secret redaction rules, and budget caps strictly in an out-of-band admin plane. |

---

## 3. Verifying what `mcpnuke` vs. `stoneburner` covers

Every check above validates the **MCP server surface** — whether the server
exposes dangerous tools, deceptive annotations, ungrounded fabrication behavior,
or broken authorization. Model-side alignment and prompt-resistance testing
belongs in **[stoneburner](https://github.com/babywyrm/stoneburner)**.

For the complete standard-by-standard vulnerability primer, see
**[docs/owasp-alignment.md](../docs/owasp-alignment.md)**.
