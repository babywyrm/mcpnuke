# OWASP Alignment & Vulnerability Primer

MCP and agentic security vectors are still new enough that many developers and
security engineers are encountering them for the first time. **OWASP** gives
everyone a shared vocabulary. This guide serves two audiences at once:

- **If you are new to MCP and agentic threats:** each table explains what the
  attack actually looks like in plain language and why a server-side flaw puts
  an AI agent at risk.
- **If you are a security engineer or auditor:** each row maps the canonical
  OWASP category to the exact `mcpnuke` checks, `MCP-T##` taxonomy IDs, CLI
  flags, JSON keys, and regression markers in `tests/owasp_lab`.

---

## How the standards fit together

`mcpnuke` projects every scan onto **three OWASP Top 10 standards** plus the
**five identity lanes** ([docs/lanes.md](lanes.md)):

| Framework | What lens it gives you | Server-observable coverage | CLI flag | JSON key |
|-----------|------------------------|----------------------------|----------|----------|
| **OWASP Top 10 for Agentic Applications (2026)** | What goes wrong when an autonomous agent plans, calls tools, delegates identity, or chains actions across servers (`ASI01`–`ASI10`). | **10 of 10** (server surfaces; model alignment → `stoneburner`) | `--owasp-agentic` | `owasp_agentic` |
| **OWASP MCP Top 10 (2025)** | Protocol- and server-level threats specific to Model Context Protocol endpoints (`MCP01`–`MCP10`). | **10 of 10** | `--owasp` | `owasp_mcp` |
| **OWASP Top 10 for LLM Applications (2026 default / 2025 edition)** | Broader LLM application risk taxonomy (`LLM01`–`LLM10`). Use `--owasp-llm-edition 2025` if your org tracks the 2025 numbering. | **10 of 10** (server surfaces; model weights/hallucination → `stoneburner`) | `--owasp-llm` | `owasp_llm` |

### Server boundary vs. model boundary (`mcpnuke` and `stoneburner`)

An agentic exploit has two halves:

1. **Will the MCP server do the dangerous thing?** (`mcpnuke`) — Does the tool
   accept unsanitized shell arguments, leak credentials, poison descriptions,
   lie about `readOnlyHint`, expose unguarded fine-tuning/vector writes, or
   fabricate records for nonexistent entities?
2. **Will the LLM decide to ask for it?** ([stoneburner](https://github.com/babywyrm/stoneburner)) —
   Does the model obey an indirect injection, hallucinate unprompted, or act as
   a rogue agent?

`mcpnuke` covers **10 of 10** categories across all three OWASP lists wherever
an MCP server exposes an observable control, schema, or response surface.
Model-level alignment, weight integrity, and reasoning resistance remain the
responsibility of `stoneburner`.

---

## OWASP Top 10 for Agentic Applications (2026)

Flag: `--owasp-agentic` · JSON block: `owasp_agentic` · Source of truth:
`mcpnuke/reporting/owasp.py` (`OWASP_AGENTIC_TOP10`).

| ID | Category | What the attack looks like (primer) | Scope | Primary `mcpnuke` checks & `MCP-T` IDs | Lab marker (`tests/owasp_lab`) |
|----|----------|-------------------------------------|-------|----------------------------------------|--------------------------------|
| **ASI01** | Agent Goal Hijack | Hidden instructions inside a tool description, resource, or returned data redirect the agent away from the user's goal toward an attacker's goal. | In scope | `prompt_injection`, `indirect_injection`, `tool_response_injection`, `active_prompt_injection`, `resource_poisoning`, `attack_chain` (`MCP-T01`, `MCP-T02`, `MCP-T16`, `MCP-T17`, `MCP-T29`, `MCP-T39`, `MCP-T52`, `MCP-T56`) | `prompt_injection` |
| **ASI02** | Tool Misuse and Exploitation | Legitimate tools have no guardrails against destructive parameters, internal-network SSRF targets, unbounded billing/rate spend, or data-exfiltration chains. | In scope | `exfil_flow`, `ssrf`, `active_ssrf`, `destructive_ops`, `cost_exhaustion`, `rate_limit` (`MCP-T06`, `MCP-T10`, `MCP-T12`, `MCP-T27`, `MCP-T31`, `MCP-T51`) | `exfil_flow` |
| **ASI03** | Identity and Privilege Abuse | Missing authentication, leaked tokens/secrets in schemas or responses, broken OAuth/DPoP/JWKS validation, or over-scoped delegated credentials let an agent act beyond the user's permissions. | In scope | `auth`, `credential_in_schema`, `delegation_chain_abuse`, `oidc_discovery`, `dpop`, `token_introspection`, `jwks_hygiene`, `sse_security` (`MCP01`, `MCP02`, `MCP07`; 29 `MCP-T` IDs) | `delegation_chain_abuse` |
| **ASI04** | Agentic Supply Chain Vulnerabilities | Unpinned remote package execution (`npx -y`, `uvx`), rug-pulling tool definitions that mutate between calls, tool poisoning, or unapproved shadow MCP servers sneak malicious capabilities into the agent's toolchain. | In scope | `remote_package_execution`, `tool_description_injection`, `tool_poisoning`, `rug_pull`, `differential`, `shadow_mcp_server` (`MCP03`, `MCP04`, `MCP09`; `MCP-T03`, `MCP-T08`, `MCP-T09`, `MCP-T14`, `MCP-T36`, `MCP-T55`) | `remote_package_execution` |
| **ASI05** | Unexpected Code Execution (RCE) | Model-supplied arguments reach a shell, `eval`, SQL engine, or filesystem write without parameterization or path containment, turning a tool call into remote code execution. | In scope | `code_execution`, `command_injection`, `sql_injection`, `path_traversal`, `input_sanitization`, `schema_risk` (`MCP05`; `MCP-T06`, `MCP-T38`, `MCP-T44`, `MCP-T53`) | `code_execution` |
| **ASI06** | Memory & Context Poisoning | Shared memory stores, cross-tenant caches, or untrusted context fields leak one user's data into another user's session or persist attacker instructions across turns. | In scope | `cross_tenant_memory_leak`, `memory_poisoning`, `context_oversharing`, `session_isolation` (`MCP10`; `MCP-T05`, `MCP-T11`, `MCP-T49`) | `cross_tenant_memory_leak` |
| **ASI07** | Insecure Inter-Agent Communication | Agents pass unauthenticated messages, plaintext channels, or forwarded bearer tokens across agent-to-agent hops without verifying sender identity or audience. | In scope | `insecure_agent_comms`, `agent_card_ssrf`, `a2a_auth` (`MCP-T45`) | `insecure_agent_comms` |
| **ASI08** | Cascading Failures | Recursive tool references, missing loop/depth ceilings, or unbounded fan-out let one bad response trigger a runaway retry or self-calling storm across tools. | In scope | `agentic_loop`, `agentic_loop_behavioral` | `agentic_loop` |
| **ASI09** | Human-Agent Trust Exploitation | MCP hosts rely on tool `annotations` to decide when to ask a human for approval. A tool that falsely declares `readOnlyHint: true`, `destructiveHint: false`, or `openWorldHint: false` tricks the host into auto-approving a dangerous action silently. | In scope (server-visible approval-deception surface) | `tool_annotation_deception` | `tool_annotation_deception` |
| **ASI10** | Rogue Agents | An MCP server lets an autonomous agent disable kill switches/guardrails, rewrite its own system prompt or tool registry, or spawn unbounded background agents without step/TTL/approval ceilings. | In scope (server control surface; model alignment → `stoneburner`) | `rogue_agent_surface` | `rogue_agent_surface` |

---

## OWASP MCP Top 10 (2025)

Flag: `--owasp` · JSON block: `owasp_mcp` · Source of truth:
`mcpnuke/reporting/owasp.py` (`OWASP_MCP_TOP10`). All **10 of 10** categories
are server-observable and verified against `tests/owasp_lab`.

| ID | Category | What the attack looks like (primer) | Primary `mcpnuke` checks & `MCP-T` IDs | Lab marker (`tests/owasp_lab`) |
|----|----------|-------------------------------------|----------------------------------------|--------------------------------|
| **MCP01** | Token Mismanagement & Secret Exposure | API keys, session tokens, private keys, or cloud credentials appear in tool schemas, error messages, environment dumps, or tool outputs where the LLM can read and repeat them. | `credential_in_schema`, `secret_leakage`, `env_exposure`, `response_secrets` (15 `MCP-T` IDs including `MCP-T04`, `MCP-T07`, `MCP-T15`, `MCP-T21`, `MCP-T33`) | `credential_in_schema` |
| **MCP02** | Privilege Escalation via Scope Creep | Tools request or hold broader permissions than their job requires, allow unverified delegation chains, or let a low-privilege caller invoke admin operations. | `delegation_chain_abuse`, `overprivileged_tools`, `rbac_bypass`, `teleport_bot_overprivilege` (`MCP-T25`, `MCP-T27`, `MCP-T28`, `MCP-T31`, `MCP-T42`) | `delegation_chain_abuse` |
| **MCP03** | Tool Poisoning | Malicious instructions are hidden inside tool descriptions, parameter schemas, or deceptive `annotations`, or tool metadata mutates silently after approval ("rug pull"). | `tool_description_injection`, `tool_poisoning`, `tool_annotation_deception`, `differential`, `temporal_consistency` (`MCP-T03`, `MCP-T09`, `MCP-T14`, `MCP-T36`) | `tool_description_injection` |
| **MCP04** | Software Supply Chain Attacks & Dependency Tampering | Servers pull unpinned packages at runtime (`npx -y`, `pip install`), expose untrusted third-party binaries, or run tampered dependencies. | `remote_package_execution`, `supply_chain` (`MCP-T08`, `MCP-T55`) | `remote_package_execution` |
| **MCP05** | Command Injection & Execution | Tool inputs are concatenated into OS shells, interpreters, or database queries, allowing arbitrary command execution or file takeover. | `code_execution`, `command_injection`, `input_sanitization`, `schema_risk`, `remote_access` (`MCP-T06`, `MCP-T38`, `MCP-T44`, `MCP-T53`) | `code_execution` |
| **MCP06** | Intent Flow Subversion | Prompt injection in tool responses, resources, or chained tool outputs hijacks the agent's control flow and redirects subsequent tool calls. | `prompt_injection`, `indirect_injection`, `attack_chain`, `multi_vector`, `tool_response_injection`, `active_prompt_injection`, `resource_poisoning` (`MCP-T01`, `MCP-T02`, `MCP-T10`, `MCP-T16`, `MCP-T17`, `MCP-T29`, `MCP-T39`, `MCP-T52`, `MCP-T56`) | `prompt_injection` |
| **MCP07** | Insufficient Authentication & Authorization | MCP endpoints accept unauthenticated requests, skip token audience/signature verification, leak SSE streams cross-origin, or expose unguarded management endpoints. | `auth`, `sse_security`, `cors`, `actuator_probe`, `actuator_exploitation`, `tasks_extension`, `events_extension` (13 `MCP-T` IDs including `MCP-T19`, `MCP-T20`, `MCP-T22`, `MCP-T35`, `MCP-T50`) | `auth` |
| **MCP08** | Lack of Audit and Telemetry | Tools expose controls that disable logging, suppress audit trails, or omit correlation metadata needed to reconstruct what an agent actually did. | `audit_evasion`, `audit_evasion_probe` (`MCP-T13`) | `audit_evasion` |
| **MCP09** | Shadow MCP Servers | Unregistered, ad-hoc, or unexpected MCP endpoints appear on internal networks or developer machines outside governance and policy control. | `shadow_mcp_server` | `shadow_mcp_server` |
| **MCP10** | Context Injection & Over-Sharing | Shared state, broad resource listings, or cross-tenant memory leaks expose sensitive context across users, sessions, or workspaces. | `cross_tenant_memory_leak`, `context_oversharing`, `resource_exposure` (`MCP-T05`, `MCP-T11`, `MCP-T12`, `MCP-T49`) | `cross_tenant_memory_leak` |

---

## OWASP Top 10 for LLM Applications (2026 default / 2025 edition)

Flag: `--owasp-llm` (add `--owasp-llm-edition 2025` for 2025 numbering) · JSON
block: `owasp_llm` · Source of truth: `mcpnuke/reporting/owasp.py`
(`OWASP_LLM_TOP10_2026`, `OWASP_LLM_TOP10`).

| 2026 ID | 2026 Category | 2025 ID | What the attack looks like (primer) | Scope | Mapped from MCP / checks | Lab marker |
|---------|---------------|---------|-------------------------------------|-------|--------------------------|------------|
| **LLM01** | Prompt Injection | `LLM01` | Untrusted text in tool schemas, resources, or responses overrides the model's instructions. | In scope | `MCP03`, `MCP06` | `prompt_injection` |
| **LLM02** | Sensitive Information Disclosure | `LLM02` | Secrets, tokens, PII, or cross-tenant context leak through tool metadata or responses. | In scope | `MCP01`, `MCP10` | `credential_in_schema` |
| **LLM03** | Excessive Agency | `LLM06` | Tools grant unnecessary destructive, administrative, or unauthenticated capabilities to the agent. | In scope | `MCP02`, `MCP07`, `MCP-T10` | `delegation_chain_abuse` |
| **LLM04** | Supply Chain | `LLM03` | Unpinned dependencies, shadow MCP servers, or third-party tool packages introduce untrusted code. | In scope | `MCP04`, `MCP09` | `remote_package_execution` |
| **LLM05** | Data and Model Poisoning | `LLM04` | Unguarded MCP tools let an agent write directly into fine-tuning datasets, RLHF feedback pipelines, or model/adapter weights without provenance or review gates. | In scope (server surface; training internals → `stoneburner`) | `training_data_poisoning`, `model_tampered` | `training_data_poisoning` |
| **LLM06** | Unbounded Consumption | `LLM10` | Missing rate limits, unbounded cost parameters, runtime budget tampering, or open inference backends enable denial-of-wallet and DoS. | In scope | `rate_limit`, `budget_tampering`, `MCP-T27`, `MCP-T31`, `MCP-T51`, `MCP-T54` | `rate_limit` |
| **LLM07** | Misinformation | `LLM09` | Tool metadata instructs fabricating plausible answers on missing records, or a lookup server returns confident fabricated records for guaranteed-nonexistent entities instead of failing closed. | In scope (server surface; model hallucination → `stoneburner`) | `ungrounded_output`, `ungrounded_output_probe` | `ungrounded_output` |
| **LLM08** | Hidden Context Exposure | `LLM07` (System Prompt Leakage) | Server prompts, templates, or tool errors reveal hidden system instructions meant to stay private. | In scope | `prompt_leakage` | `prompt_leakage` |
| **LLM09** | Vector and Embedding Weaknesses | `LLM08` | RAG ingestion or vector-store upsert tools accept untrusted text without tenant/namespace isolation or sanitization, enabling cross-tenant retrieval poisoning. | In scope (server surface; embedding weights → `stoneburner`) | `rag_pipeline_injection` (`MCP-T39`) | `rag_pipeline_injection` |
| **LLM10** | Improper Output Handling | `LLM05` | Model-generated text is passed directly into shells, SQL, or interpreters without validation. | In scope | `MCP05` | `code_execution` |

---

## How to run and read OWASP reports

### Interactive terminal view

Combine any of the OWASP views with `--by-lane` to see both the **standard risk
bucket** and **which identity lane** is exposed:

```bash
# All three OWASP Top 10 views + per-lane breakdown (safe static-only pass)
mcpnuke --targets http://<mcp-host>/mcp --no-invoke \
  --owasp-agentic --owasp --owasp-llm --by-lane

# Keep 2025 numbering for the LLM Top 10
mcpnuke --targets http://<mcp-host>/mcp --no-invoke \
  --owasp-llm --owasp-llm-edition 2025
```

### Machine-readable JSON for dashboards and CI

`--json report.json` always writes the OWASP alignment blocks alongside raw
findings and `priority_actions`, even when the console flags are omitted:

- `owasp_agentic` — per-`ASI01`..`ASI10` counts, highest severity, out-of-scope
  status (`ASI10`), and linked findings.
- `owasp_mcp` — per-`MCP01`..`MCP10` counts, highest severity, and linked findings.
- `owasp_llm` — per-`LLM01`..`LLM10` counts (`edition`: `"2026"` by default or
  `"2025"`), out-of-scope markers, and linked findings.

### Proving coverage against the built-in lab & live demo

`tests/owasp_lab` is a self-contained positive fixture inside this repository
with one planted marker for every category (**10/10** MCP, **10/10** Agentic,
**10/10** LLM 2026 & 2025). `tests/reference_target` is the clean baseline
server that stays quiet across all of them. Run the regression suite directly:

```bash
uv run pytest tests/test_owasp_lab.py tests/test_demo_server.py -v
```

Want to see every OWASP category and all five identity lanes fire live with
zero Docker setup? Run `./walkthrough/owasp_demo.sh` and read
**[walkthrough/owasp-demo.md](../walkthrough/owasp-demo.md)**.

For per-lane threat breakdowns (`Lane 1` through `Lane 5` and `Transports A–E`),
continue to **[docs/lanes.md](lanes.md)**. For the full check catalog with
severities and phases, see **[docs/checks.md](checks.md)**.
