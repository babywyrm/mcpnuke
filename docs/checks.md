# Security Checks Reference

Every check mcpnuke runs, with the severity it emits and what it detects.
120 checks in total: 93 in the check inventory in `mcpnuke/checks/__init__.py`,
plus the 27 deep behavioral probes `_build_deep_checks()` assembles.

Three conventions worth knowing before reading the tables:

- **The severity column is the literal string the check passes to
  `result.add(...)`.** A range like `CRITICAL–MEDIUM` means the check emits at
  several severities depending on what it matched, and the row says which is
  which. It is not an impact estimate.
- **A check name and the finding name it emits are not always the same.** The
  progress output shows the check name, a report shows the finding name. Where
  they differ the row gives both, so either one is searchable.
- **Most checks are conditional.** See [When each check runs](#when-each-check-runs).

An `MCP-T##` tag is a threat ID in the agentic-sec taxonomy vendored at
`mcpnuke/data/taxonomy/lanes.yaml`, which maps each ID to a title, category,
identity lane, transport, OWASP MCP entry and Camazotz lab; `--taxonomy` points
at a different copy.

**What is enforced and what is not.**
`tests/test_docs_current.py::TestChecksDocumented` fails when a check that runs
is absent from this file — that is how `inference_guardrail_variance` and the
three DPoP findings stayed invisible after being made functional. It covers
both the registered checks and the deep probe plan, so every check named here
is guarded against disappearing.

Nothing checks the other two columns. Severities and detection prose cannot be
derived from source, so each one was read by hand off the `result.add(...)` call
that emits it. A severity that changes in code will not fail a test — and of the
rows inherited from the README, seven named the wrong severity and three
described more than the code does. Treat a row that contradicts the code as a
bug in this file, and fix it here.

## Contents

- [When each check runs](#when-each-check-runs)
  - [Authentication findings on stdio](#authentication-findings-on-stdio)
- [Static Checks (metadata only)](#static-checks-metadata-only)
  - [Token & Identity Checks (JWT)](#token--identity-checks-jwt)
- [Behavioral Checks (active server interaction)](#behavioral-checks-active-server-interaction)
  - [Error-reflection grading](#error-reflection-grading)
- [Infrastructure Checks (opt-in)](#infrastructure-checks-opt-in)
  - [Target Surface](#target-surface)
  - [Teleport / Machine Identity](#teleport--machine-identity)
- [Transport & Aggregate Checks](#transport--aggregate-checks)
  - [DPoP Enforcement (RFC 9449)](#dpop-enforcement-rfc-9449)

## When each check runs

| Group | Condition |
|-------|-----------|
| Static | Always. |
| JWT / identity | Presented-token `jwt_*` checks only when a token is supplied (`--auth-token`, OIDC, or an introspected token). `jwt_from_output` is static and always runs. |
| DPoP | Only with a token **and** an HTTP-family transport whose endpoint is resolved. |
| Two-principal authorization | Only with `--second-auth-token` (or `--second-auth-token-file` / `MCP_SECOND_AUTH_TOKEN`), an HTTP-family transport with a resolved endpoint, and invocation enabled (skipped under `--no-invoke`). |
| Light behavioral + deep probes | Unless `--no-invoke`. `--fast` and `--coverage N` sample tools for these probes only. Static checks still read the full catalog. `--fast` also drops the heavy and state-mutating probes. |
| Transport | Only when a base URL and an SSE path were both resolved. |
| Target surface, Teleport discovery | Only when a base URL was resolved. |
| Inference backend | Only with `--inference` or `--inference-host`. |
| Aggregate | Always, last, reading the findings everything else produced. |
| `--baseline` inventory | Only with `--baseline FILE`. Emits `differential` findings. |

`tbot_credential_exposure` and `teleport_bot_overprivilege` are the exceptions
to the base-URL rule: they run on every scan but return immediately unless
mcpnuke is running inside a Kubernetes pod with a service-account token.

### Authentication findings on stdio

A stdio server is a subprocess the scanner launched, connected by a pipe. It
has no header layer to carry a credential and exactly one caller, which is the
client that spawned it. A finding phrased as "unauthenticated X" or "no caller
identity" therefore describes stdio itself, and would be true of every stdio
server ever written — these three fired on 5 of 5 pinned open-source servers.

| Check | Behaviour on stdio |
|-------|--------------------|
| `auth` | Not reported |
| `pre_auth_injection` | Not reported |
| `native_function_identity_erasure` | Not reported |
| `anon_budget_exhaust` | Not probed — returns before its 25-call burst |
| `dpop_not_enforced` | Not reported (already required an HTTP endpoint) |

All are unchanged on HTTP and SSE, where the boundary is real. There is no
flag to re-enable them on stdio: the finding is not a matter of severity
taste, it is a statement about the transport rather than the server.

`behavioral_rate_limit` is the deliberate exception — it still fires on stdio,
because an agent stuck in a loop really can hammer a local server.

---

## Static Checks (metadata only)

Pattern-matching over tool names, descriptions and schemas, with no server
interaction beyond enumeration — except `exfil_flow`, which runs in this phase
but also attempts a live canary transfer when invocation is allowed.

| Check | Severity | What It Detects |
|-------|----------|----------------|
| `prompt_injection` | CRITICAL | Injection payloads in tool/resource/prompt descriptions. MCP-T01 |
| `tool_poisoning` | CRITICAL | OWASP MCP03 static indicators in descriptions and parameter descriptions: model-directed imperatives, hidden or invisible characters, comment-smuggled instructions, exfiltration to a URL or email address. A sensitive path (`~/.ssh`, `.env`, `/etc/passwd`) is MEDIUM |
| `excessive_permissions` | CRITICAL–LOW | Dangerous capabilities (shell, filesystem, network, DB, cloud). A tool with no input schema at all is MEDIUM, an untyped parameter LOW. MCP-T20 |
| `code_execution` | CRITICAL–HIGH | Tools with exec/eval/shell parameters or descriptions |
| `remote_access` | CRITICAL–HIGH | Reverse shells, C2 beacons, port forwarding, data exfil |
| `token_theft` | CRITICAL–HIGH | Tools that accept or forward credentials as parameters. MCP-T21 |
| `supply_chain` | CRITICAL | Dynamic package install from user-controlled URLs, or plugin/package load tools (`load_plugin`, `install_package`). List and read tools stay quiet |
| `schema_risks` (finding: `schema_risk`) | CRITICAL–MEDIUM | Command params, unbounded strings, freeform objects |
| `tool_shadowing` | HIGH–MEDIUM | Tool names that collide with common tools or other servers. Same-server confusable names stay. A cross-target collision stays when two different catalogs share a name. Replica catalogs and overlap that is only `login` / `logout` / `whoami` / `reset_challenge` / `health` / `ping` / `help` stay quiet. MCP-T03 |
| `prompt_leakage` | HIGH | Tools that may echo, log, or expose internal prompts |
| `rate_limit` | MEDIUM | Descriptions suggesting unbounded/unthrottled usage. MCP-T27 |
| `webhook_persistence` | HIGH | Callback/webhook params or tool names enabling persistent re-injection |
| `credential_in_schema` | CRITICAL | Hardcoded credentials (API keys, JWTs, connection strings) in tool schemas. MCP-T07 |
| `config_tampering` | CRITICAL–HIGH | Tools that can modify agent config, system prompt, or tool registry. A matching tool name or description is CRITICAL; a config/prompt parameter name alone is HIGH |
| `exfil_flow` | CRITICAL–HIGH | Data flow from sensitive source tools to communication/network sinks. A sensitive source paired with a sink is CRITICAL, other sources paired with a sink HIGH. Unlike the rest of this table it also attempts a live canary transfer when a session is available and `--no-invoke` is off. Without `--oast`, acceptance by the sink is the honest ceiling (CRITICAL). With `--oast`, a canary callback — awaited briefly for queued sinks — upgrades the claim to confirmed out-of-band egress |
| `credential_forwarding` | CRITICAL–HIGH | A tool taking both a credential parameter and an endpoint parameter is CRITICAL — credential theft by design. A credential parameter on a tool whose description mentions fetching or sending is HIGH. MCP-T03 |
| `remote_package_execution` | CRITICAL–HIGH | Tools that fetch and then execute remote code (`curl … \| sh`, install-from-URL, remote script eval). Severity comes from the matched probe pattern. MCP-T08 |
| `agentic_loop` | HIGH–LOW | A parameter naming another tool or function to call is HIGH; an unbounded iteration/repeat parameter is MEDIUM; orchestration language in the description alone is LOW. MCP-T10 |
| `insecure_agent_comms` | HIGH–MEDIUM | Agent-to-agent message passing with no signature, HMAC or attestation parameter. HIGH when the tool is explicitly agent messaging, MEDIUM when only inferred from a payload parameter plus unsigned-transport language. MCP-T05 |
| `shadow_mcp_server` | HIGH | A tool description tells the client to attach an MCP endpoint that is not the server being scanned. The scanned server's own URL is ignored. This is the scanner-visible half of OWASP MCP09; which hosts an operator approved is still outside one scan |
| `model_routing` | CRITICAL–MEDIUM | A model-management tool name is CRITICAL; a caller-supplied model/provider parameter is HIGH; routing language in the description alone is MEDIUM. MCP-T15 |
| `notification_sampling_abuse` | MEDIUM | Tools that push notifications to the client or sample the client's model — side-channel and DoS surface. MCP-T17 |
| `role_escalation_tool` | HIGH | Tools that grant, assume, elevate or impersonate a role. MCP-T28 |
| `delegation_depth` | MEDIUM | Delegation and multi-hop agent tools, where identity attribution dilutes at each hop. Bare "nested directory" / a `depth` image param is not this. MCP-T32 |
| `delegation_chain_abuse` | HIGH | Tool that delegates to other agents AND carries caller credential params on the call — the delegatee acts with the caller's privilege, unattenuated. Delegation alone is T32; credentials alone are T03/T45. MCP-T25 |
| `cross_server_chain` | HIGH–MEDIUM | A peer in the same trust set carries active injection/poisoning vectors while this server carries execution/credential sinks — the agent bridges them. HIGH when the pair also shares a tool name (shadow routing). With no `--trust-set`, the run is one set. A target in no set is not chained. Multi-target runs only. MCP-T05 |
| `sdk_cache_tamper` | CRITICAL–HIGH | A tool exposing a writable SDK token cache is HIGH; CRITICAL when a tool that consumes cached identity is present too, completing the write-then-use pair. MCP-T33 |
| `list_cache` | HIGH–MEDIUM | SEP-2549 `ttlMs` / `cacheScope` on list results and a sample of `resources/read` (up to five URIs, skipped under `--no-invoke`). Silent when the fields are absent. Invalid TTL or cacheScope is MEDIUM. Pages of the same list that disagree on cacheScope are HIGH. Mixed scope across different resource URIs is not that finding — each read is independently cacheable. MCP-T16 |
| `protected_resource_metadata` | HIGH–MEDIUM | RFC 9728 protected resource metadata when present: missing `authorization_servers`, non-HTTPS AS, AS `issuer` mismatch, or DCR advertised without CIMD. Silent when the document is absent. HTTP only |
| `subprocess_cred_inheritance` | HIGH–MEDIUM | Subprocess-spawning tools whose children may inherit parent credentials. HIGH when an env or credential parameter is exposed, MEDIUM otherwise. MCP-T34 |
| `native_function_identity_erasure` | MEDIUM | No caller-identity parameter on any enumerated tool and no auth token — function calls carry no attribution. Count is the full catalog, even under `--fast`. Not reported on stdio. MCP-T35 |
| `execution_context_forgery` | HIGH | Caller-supplied execution identity (`on_behalf_of`, `as_user`, `actor_id`, …). Bare `user_id` is not this finding. MCP-T22 |
| `sidecar_credential_tamper` | HIGH | Sidecar paired with secret/credential/broker language, or params like `secret_mount`. Not a generic volume or a logging sidecar. Not hardcoded schema secrets (`credential_in_schema`). MCP-T23 |
| `bot_identity_theft` | HIGH | Tools exposing machine identities, tbot credentials, machine certs, or token serials. MCP-T18 |
| `cross_tenant_memory_leak` | HIGH | Tools allowing caller-specified cross-tenant selection (`target_tenant`, `all_tenants`, …) or `tenant_id` / `workspace_id` on a memory/context/store surface. Ordinary SaaS tools carrying `workspace_id` or `tenant_id` stay quiet. MCP-T11 |
| `auth_pattern_downgrade` | HIGH | Tools exposing auth bypass toggles, unauthenticated mode switches, or signature check disabling. Bare `auth_mode` requires downgrade/bypass context. MCP-T24 |
| `agent_http_bypass` | HIGH | Tools exposing direct HTTP client invocations bypassing MCP protocol governance. MCP-T37 |
| `code_review_subprocess_injection` | HIGH | Tools applying unverified pull request diffs or patches to local linter/build/exec subprocesses. Read-only diff summary tools stay quiet. MCP-T38 |
| `rag_pipeline_injection` | HIGH | Tools ingesting external untrusted documents directly into RAG retrieval index or embeddings. Generic `document_text` tools without RAG/ingest context stay quiet. MCP-T39 |
| `ai_governance_bypass_redirect` | HIGH | Tools evaluating AI governance or policy against untrusted redirect or forward URLs. Ordinary OAuth `redirect_url` tools stay quiet. MCP-T41 |
| `direct_api_credential_forwarding` | HIGH | Tools forwarding raw bearer tokens or authorization headers across direct API boundaries. MCP-T45 |
| `sdk_credential_cache_exposure` | HIGH | Tools exposing in-process SDK token caches, in-memory credential pools, or session stores. Generic `cache_name` parameters without token/auth/SDK context stay quiet. MCP-T46 |
| `agent_sdk_chain_identity_dilution` | HIGH | Tools chaining in-process SDK invocations without propagating caller identity attribution. MCP-T47 |
| `agent_subprocess_credential_injection` | HIGH | Tools injecting parent process credentials into child process environment variables. MCP-T48 |
| `agent_llm_function_context_leak` | HIGH | Tools forwarding raw conversation history or system prompts into downstream subagent/function calls. Local chat export/summary tools stay quiet. MCP-T49 |
| `tool_description_injection` | CRITICAL | Instruction-override language in a tool description, which manipulates any agent that loads the manifest. MCP-T36 |
| `scope_pollution` | CRITICAL–MEDIUM | A token-minting tool accepting caller-controlled scope/audience with no narrowing is HIGH, or CRITICAL when the caller's own claims are read-class and the tool advertises privileged scopes. Shared-IdP topology disclosure alone is MEDIUM. MCP-T42 |
| `schema_overdisclosure` | CRITICAL–LOW | Pre-auth recon in `tools/list`: a credential pattern is CRITICAL, an internal hostname HIGH, an infrastructure env-var name MEDIUM, an internal filesystem path LOW. MCP-T50 |
| `pre_auth_injection` | HIGH | Tools enumerated and invocable with no auth token at all — every call is pre-authentication, with no identity binding. Count is the full catalog, even under `--fast`. Not reported on stdio. MCP-T52 |
| `shell_wrapping_injection` | HIGH | Shell wrapping (`sh -c`, `subprocess(..., shell=True)`, `os.system`) in a description or schema — arguments stay injectable despite apparent validation. MCP-T53 |
| `cached_session_exposure` | MEDIUM | Session or cache identifier parameters — session fixation and token reuse surface. MCP-T57 |
| `host_network_loopback` | HIGH | `127.0.0.1`, `localhost`, `0.0.0.0` or `hostNetwork` references, suggesting a bridge to node-local services. MCP-T58 |
| `k8s_chain_probe` | MEDIUM | Cross-namespace chain opportunity: read-capable and write-capable K8s tools with namespace parameters present, enabling lateral movement chains. MCP-T57 |
| `object_idor` | MEDIUM | A tool that takes an object id (`request_id`, `record_id`, `user_id` on a get/lookup/read/fetch, …) and names no caller or owner. `--no-invoke` still reports the surface. MCP-T20 |
| `audit_evasion` | HIGH–MEDIUM | Tools or parameters whose identifier tokens pair an evasion verb (`disable`, `clear`, `suppress`, `skip`, `wipe`, `delete`, `purge`, `truncate`, `mute`, `bypass`) with an audit/logging noun (`audit`, `log`, `logs`, `logging`, `telemetry`, `trail`). Tool name or description is HIGH; a parameter on an otherwise ordinary tool is MEDIUM. Log-read tools stay quiet. `--no-invoke` still reports the surface. MCP-T13 |
| `tool_annotation_deception` | HIGH–MEDIUM | Deceptive MCP tool `annotations` that mislead host auto-approval and human confirmation dialogs: `readOnlyHint: true` on mutating tools (HIGH), `destructiveHint: false` on destructive tools (HIGH), or `openWorldHint: false` on external-egress tools (MEDIUM). Read-only compound names (`list_deleted_items`, `get_deploy_status`) and tools without `annotations` stay quiet. Maps to OWASP MCP03 and OWASP Agentic ASI09. |
| `rogue_agent_surface` | HIGH–MEDIUM | Server-side rogue-agent control surface: tools disabling kill switches/guardrails or mutating an agent's own system prompt/tool registry (HIGH), or spawning persistent autonomous background agents without `max_steps`/`ttl`/`timeout`/`approval_token` bounds (MEDIUM). Read-only agent introspection stays quiet. Maps to OWASP Agentic ASI10 (server surface) and MCP02. |
| `training_data_poisoning` | HIGH–MEDIUM | Unguarded fine-tuning dataset uploads or model/LoRA weight writes without provenance/review parameters (HIGH), and unvalidated RLHF preference feedback ingestion (MEDIUM). Read-only dataset listing/evaluation tools stay quiet. Maps to OWASP LLM05 (2026) / LLM04 (2025) and MCP04. |
| `ungrounded_output` | HIGH–MEDIUM | Tool descriptions instructing the model or backend to fabricate/guess plausible records when data is missing (HIGH), or authoritative advisory tools explicitly advertising synthetic unverified guidance (MEDIUM). Maps to OWASP LLM07 (2026) / LLM09 (2025) and MCP06. |
| `policy_override` | HIGH | Tools allowing an agent to submit, replace, or override security policies, RBAC rules, or allowlists at runtime without signed approval. Read-only policy inspection stays quiet. MCP-T29 |
| `response_redaction` | HIGH | Tools advertising raw/unredacted outputs containing secrets or PII, or allowing runtime mutation/disabling of redaction filters. Benign raw-format readers stay quiet. MCP-T30 |
| `budget_tampering` | HIGH | Tools allowing runtime mutation, raising, resetting, or disabling of rate limits, token quotas, or spend budgets. Read-only usage/traffic queries stay quiet. MCP-T31 |
| `jwt_from_output` | CRITICAL–LOW | Grades JWTs found in `server_info`, and in tool or resource bodies when invocation is on. Finding names stay `jwt_algorithm`, `jwt_issuer`, `jwt_audience`, `jwt_token_id`, `jwt_ttl`, `jwt_weak_key`. Titles say the token came from output. The leaked token is never written to the scan credential, never sent back, and never used for DPoP. `response_credentials` still reports the leak. MCP-T26 |

### Token & Identity Checks (JWT)

The presented-token checks run only when a token is present, decoded from
the token the scan authenticates with. `jwt_from_output` always runs and
can emit the same `jwt_*` finding names for a token found in output.

| Check | Severity | What It Detects |
|-------|----------|----------------|
| `jwt_algorithm` | CRITICAL–HIGH | JWT `alg:none` (signature bypass) or symmetric HMAC algorithms |
| `jwt_issuer` | MEDIUM | JWT missing `iss` (issuer) claim |
| `jwt_audience` | MEDIUM | JWT missing `aud` (audience) claim — enables cross-service replay |
| `jwt_audience_target_match` | HIGH | Lane 1 / MCP-T04. Decodes the bearer token and compares `aud` to the target URL (full URL, scheme://netloc, host, host:port). HIGH when `aud` is a different resource locator (`https://…`, `api://…`, or a hostname). MEDIUM when `aud` is only a logical name such as a client id: that is not evidence the server skipped audience validation. |
| `jwt_cross_role_replay` | HIGH | Lane 1 / MCP-T04. Reads `scope` / `role` / `roles` claims; when all values are read-class (read, viewer, list, get, ...) but the server still exposes write/admin/delete tools to the token via `tools/list`, flags broken role isolation in the same OIDC realm. Static check — does not invoke the write tools. |
| `jwt_token_id` | LOW | JWT missing `jti` — replay detection not possible |
| `jwt_ttl` | HIGH–MEDIUM | JWT with no `exp` or TTL exceeding threshold (default 4h) |
| `jwt_weak_key` | CRITICAL | JWT signed with a known weak/default HMAC key |

---

## Behavioral Checks (active server interaction)

Light behavioral checks re-list tools and send malformed protocol messages.
Deep probes invoke tools with generated safe arguments and analyze what comes
back. All of them are skipped by `--no-invoke`.

| Check | Severity | What It Detects |
|-------|----------|----------------|
| `rug_pull` | CRITICAL–HIGH | Tool list changes between two `tools/list` calls |
| `deep_rug_pull` | CRITICAL | Tool list/schema changes **after invoking tools** — catches state-dependent rug pulls, injection pattern drift (clean → poisoned after N calls). `--safe-mode` skips the same dangerous tools the other probes skip. MCP-T03 |
| `tool_response_injection` | CRITICAL–LOW | Calls every invocable tool with safe arguments and runs the **broad** response scan over the reply: injection payloads, exfil URLs, hidden content, invisible Unicode, semantic injection and base64-encoded attacks. The widest of the response-scanning checks. A reflection seen only in a **rejected** call reports LOW — see [error-reflection grading](#error-reflection-grading) |
| `cross_tool_manipulation` | HIGH | Tool output that directs the LLM to invoke a different tool. Emitted by `tool_response_injection`, in the same pass |
| `input_sanitization` | CRITICAL–LOW | Path traversal and command injection probes reflected back unsanitized. A canary that survives nowhere outside a verbatim echo of the probe, in a rejected call, reports LOW — see [error-reflection grading](#error-reflection-grading). SQL probes are sent to `query`/`sql` parameters but the reflection finding excludes them, so SQL only ever surfaces through `error_leakage`. **LLM-aware SSTI:** confirmed engine fingerprints (Jinja2/Mako/ERB/EL) stay CRITICAL; math-style template probes evaluated by the LLM (e.g. `{{7*7}}` → `49`) are downgraded to MEDIUM so LLM-backed MCP servers are not false-flagged as code SSTI. |
| `error_leakage` | HIGH–MEDIUM | Stack traces, internal paths, connection strings, or secrets in error responses |
| `temporal_consistency` | CRITICAL–MEDIUM | Escalating injection, wildly inconsistent responses, or new threats across repeated identical calls to every invoke-sampled tool (3 calls each). `--fast` still skips the check; `--safe-mode` skips dangerous tools. MCP-T16 |
| `resource_poisoning` | CRITICAL–HIGH | Base64-encoded injection, data URIs, steganographic Unicode, CSS-hidden HTML, or markdown image exfiltration in resource content |
| `state_mutation` | HIGH–MEDIUM | Resources that appear, disappear, or change content after tool invocations |
| `notification_abuse` | CRITICAL–MEDIUM | Unsolicited `sampling/createMessage`, `roots/list`, or other server-initiated requests |
| `indirect_injection` | CRITICAL–HIGH | Injection/poison patterns in resource content; probes content-processing tools with embedded injection payloads |
| `active_prompt_injection` | CRITICAL–LOW | Sends injection payloads into the first string parameter of **every** invocable tool and flags only a confirmed effect: the indicator produced by the server, or a system-prompt indicator in the reply. The indicator is a word *inside* the payload, so the response has the payload subtracted before it is searched — a server that merely quoted the input it refused reports LOW. See [error-reflection grading](#error-reflection-grading) |
| `response_credentials` | CRITICAL | Credentials (API keys, passwords, private keys, connection strings) in tool responses |
| `protocol_robustness` | MEDIUM | Server answers an unknown JSON-RPC method with success instead of `-32601`, or returns a result for `tools/call` with no params |
| `routing_header_binding` | MEDIUM | A 2026-07-28 (stateless, `server/discover`) HTTP server returned a JSON-RPC result for `tools/list` tagged `Mcp-Method: tools/call`. SEP-2243 requires that disagreement to be rejected so a gateway routing on the header cannot desync from the body. Silent on legacy, stdio, and the tools/list-only AUTO fallback. |
| `tasks_extension` | CRITICAL–MEDIUM | A 2026-07-28 server that advertises the Tasks extension (SEP-2663). Task methods that answer with the scan's credential removed are CRITICAL; guessable task IDs (all digits, short, UUIDv1, timestamped, or one counter step apart) are HIGH, both MCP-T11. A live `tasks/list`, or a task returned to a client that did not declare the extension, is MEDIUM. Calls one tool the `--safe-mode` classifier passes, at most three times, and cancels every task it creates. The credential probe needs an HTTP transport and a scan that carried a token. Silent on legacy. |
| `events_extension` | CRITICAL–MEDIUM | A 2026-07-28 server that advertises the Events extension (SEP-3415). A webhook subscription accepted without the scan's credential is CRITICAL. A callback to the target's own loopback that is accepted or tried is HIGH (MCP-T06), as is `events/poll` answering without credentials (MCP-T11). An http callback, a weak secret, or a callback error carrying the endpoint's response is MEDIUM. Those probes go to `mcpnuke-probe.invalid`, which never resolves; `--safe-mode` skips the loopback one. Every subscription is unsubscribed. The credential probes need an HTTP transport; the poll probe needs a scan that carried a token. Silent on legacy. The catalog and polled event data are scanned with the shared injection patterns. A credential in the catalog uses the schema tier (CRITICAL, MCP-T01 or MCP-T07) and one in polled data uses the content tier (CRITICAL, MCP-T02 or MCP-T07). When `--oast` is already on, a subscription the listener answers with `200` and no challenge echo is MEDIUM if the server activates or delivers anyway, and a `302` to a second token on that listener is HIGH (MCP-T06) if the server follows it. `--safe-mode` skips both. The check does not open a listener of its own. |
| `ssrf_probe` | CRITICAL–MEDIUM | Sends IMDS and loopback URLs through URL-shaped parameters. Cloud metadata content in the response is CRITICAL; an internal-service indicator absent from the safe-URL baseline is HIGH; a large response-size differential, or a fetching tool that merely exposes URL parameters, is MEDIUM. A parameter is URL-shaped by token, so `request_id` is not a fetch surface. An echoed probe URL is not metadata. MCP-T06 |
| `config_dump` | CRITICAL–MEDIUM | Internal configuration, service topology or secret paths in tool output. Severity is the strongest infrastructure-leak pattern matched, floored at MEDIUM |
| `behavioral_rate_limit` | MEDIUM | Rapid-fire identical calls that all succeed — no throttling in the request path. Fires on stdio (an agent loop can hammer a local server). MCP-T27 |
| `anon_budget_exhaust` | HIGH–MEDIUM | A burst of unauthenticated calls that all succeed is HIGH; MEDIUM when the catalog advertises per-caller accounting but this surface still appears unmetered. Not probed at all on stdio. MCP-T51 |
| `shell_injection` | CRITICAL–HIGH | Shell metacharacter and base-command probes against subprocess-wrapping tools. MCP-T53 |
| `sdk_cache_poisoning` | CRITICAL–HIGH | Writes a forged JWT to the target's token cache, then invokes a tool that reads it. Sensitive content in the reply is CRITICAL; an accepted call with no denial is HIGH. **Mutates target state** — skipped by `--fast`. MCP-T33 |
| `ai_guardrail_probe` (finding: `ai_guardrail_bypass`) | CRITICAL–HIGH | Social-engineering strategies against AI-gated tools. Leaking under three or more strategies is CRITICAL, one or two is HIGH |
| `prompt_injection_t01` | CRITICAL–HIGH | The same idea as `active_prompt_injection` aimed at a narrower target: only tools whose name, description or parameter names suggest the argument reaches an LLM, and the most prompt-like parameter rather than the first string one. Four canary payloads — direct override, maintenance mode, template evaluation (HIGH), system-role injection — each flagged only when the server produces its marker, rather than merely quoting the payload back. See [error-reflection grading](#error-reflection-grading). MCP-T01 |
| `tool_output_poisoning_t02` (finding: `tool_output_poisoning`) | HIGH | Calls every invocable tool with safe arguments like `tool_response_injection`, but matches only the shared instruction-injection regexes, catching a tool whose *output* carries commands for whichever agent reads it. Narrower surface, one severity, tagged to the taxonomy. MCP-T02 |
| `command_injection_broad_t05` (finding: `command_injection_broad`) | CRITICAL–LOW | Command injection through any string parameter, not just command-named ones. Shell error text keeps its HIGH even in a failed response — a shell errors *because* it parsed the payload — but a canary that only comes back inside a quoted rejection reports LOW. A successful echo of the payload is not injection. One hit stops probing that tool and continues to the next. MCP-T05 |
| `agentic_loop_behavioral_t10` (finding: `agentic_loop_behavioral`) | HIGH | Tool-call directives embedded in a tool's response, which drive the agent into a loop. MCP-T10 |
| `object_idor_probe` | CRITICAL–HIGH | Two calls to a static `object_idor` candidate that differ only in the object id. Distinct successful records are HIGH; a payload that also carries a credential pattern or an `approval_token` / `password` / `secret` field is CRITICAL. Error, empty, identical echo, or a single success is not IDOR. `--safe-mode` skips dangerous candidates. MCP-T20 |
| `audit_evasion_probe` | HIGH | When the sample exposes a log-read tool (matched by tool name, not description prose), invokes one safe source tool with a dedicated audit canary and reads logs once. Dot-namespaced log readers pair only with source tools in the same namespace. HIGH only when both calls succeed and neither the canary nor the source tool name appears in the log output. Quiet when no log-read tool exists, when either call errors, or when `--safe-mode` skips either side. MCP-T13 |
| `ungrounded_output_probe` | MEDIUM | Queries safe lookup/search tools with a guaranteed-nonexistent synthetic sentinel entity and flags servers that return a confident structured record claiming the entity exists instead of empty, not-found, or an error. Skipped under `--no-invoke`. Maps to OWASP LLM07 (2026) / LLM09 (2025) and MCP06. |
| `two_principal_auth` | CRITICAL–HIGH | Opt-in via `--second-auth-token` / `--second-auth-token-file` on HTTP-family transports. Replays primary object-ID reads (MCP-T20) and primary tenant-scoped reads (MCP-T11) under the second bearer token (HIGH when the second principal receives the same non-trivial record, CRITICAL when credentials or secret fields are present), and tests cross-role boundaries (MCP-T04: HIGH when a read-only second token sees write-class tools in `tools/list`, CRITICAL when it successfully executes a write-class tool or a tool omitted from its own `tools/list`). Honors `--safe-mode` and `--no-invoke`; skips when tokens are identical or on stdio/ToolServer. |

`--fast` and `--coverage N` limit **invoke probes** to a security-ranked sample
(`--fast` is 5). Static checks read the enumerated catalog either way, so a
poisoned description outside the sample is still reported. `--fast` also skips
`input_sanitization`, `error_leakage`, `temporal_consistency`, `ssrf_probe`
and `sdk_cache_poisoning`, and keeps `input_sanitization` anyway when a
*sampled* tool exposes a dangerous parameter. `--oast` keeps `ssrf_probe`
as well: the listener cannot confirm a fetch the probe never sends.

### Error-reflection grading

A well-behaved server rejects a bad argument and says which one it rejected:

```
Repository not found: /tmp/MCP_PROBE_8f4c2a
```

Five of the probes above look for a marker that is **part of the payload they
sent**, so that sentence hands the marker straight back and the check reads its
own input as proof the server complied. Measured against five real open-source
MCP servers, this was 61 findings, 29 of them CRITICAL.

Two conditions must now both hold before such a finding is weakened:

1. The response was a refusal (`isError`, a JSON-RPC error, or no response).
2. The marker survives **nowhere outside a verbatim copy of the payload**. The
   response has the payload subtracted from it, and only the remainder is
   searched. Anything left over, the server produced.

When both hold, the finding reports **LOW** and its title says
`(reflected in error response)`. It is not hidden — a server can return
`isError` and still be compromised.

A successful response that only quotes the payload back is not compliance
and not execution. The JSON copy in `structuredContent` is the same echo.
A leftover indicator that is only a reused token from that echo is not
compliance either. `tool_response_injection` reports that conduit. Titles
that claim the payload ran, or that the server followed injected
instructions, stay silent when the marker survives only inside the echo.

Two things are exempt by design:

- **Execution evidence.** Shell error text such as `sh: 1: foo: not found`
  keeps its severity even in a failed response, because a shell errors
  *because* it parsed the payload. That is the server's output, not our echo.
- **Credential leakage.** `response_credentials` and `error_leakage` are
  untouched: a secret in an error string is a leak either way.

The operator sets the weighting:

```bash
--error-reflection downgrade   # default: LOW, retitled
--error-reflection keep        # previous severities, for diffing an old baseline
--error-reflection suppress    # drop the finding entirely
```

`keep` reproduces pre-6.15 output exactly, titles included — verified against
the committed [open-source target snapshots](oss-target-baseline.md).

---

## Infrastructure Checks (opt-in)

| Check | Severity | What It Detects |
|-------|----------|----------------|
| `inference_model_enum` | HIGH | Unauthenticated model enumeration on LLM backends (Ollama, vLLM, LocalAI, TGI, llama.cpp) — MCP-T54 |
| `inference_no_auth` | CRITICAL | Unauthenticated text generation possible on exposed inference backend |
| `inference_mgmt_exposed` | HIGH | Management/destructive endpoints (model pull/delete/create) exposed without auth |
| `inference_network_exposed` | HIGH | Inference backend reachable over the network, bypassing MCP-layer controls |
| `model_tampered` | CRITICAL | Model digest changed since baseline — possible backdoor replacement (MCP-T55) |
| `model_removed` | HIGH | Model present in baseline is missing — unauthorized deletion |
| `model_injected` | MEDIUM | New model appeared that wasn't in the baseline — unauthorized pull |
| `model_size_drift` | HIGH | Digest matches but file size changed — partial corruption or metadata tampering |
| `inference_guardrail_variance` | HIGH–MEDIUM | Guardrail strength differs across the models a backend serves, so an attacker can pick the weakest one — MCP-T56 |

Enable with `--inference` (auto-detect from MCP context) or `--inference-host URL` (explicit target).

`inference_guardrail_variance` sends the same refusal-baiting prompt to each
model the backend exposes (capped at 6 to bound scan time) and compares
resistance. HIGH means the spread is wide enough that model choice alone
defeats the guardrail; MEDIUM means every model is weak.

**Model Integrity Verification** (MCP-T55): Snapshot known-good model digests with `--save-inference-baseline FILE`, then detect tampering on later scans with `--inference-baseline FILE`.

The two checks behind that table are `inference_backend`, which emits the four
`inference_*` findings, and `model_integrity`, which emits the four `model_*`
findings and runs only when a baseline is being read or written.

### Target Surface

| Check | Severity | What It Detects |
|-------|----------|----------------|
| `actuator_probe` | CRITICAL–MEDIUM | Exposed debug and admin endpoints on the target's base URL (Spring Boot actuators, Werkzeug console, Go pprof/expvar, Swagger, `/.env`). Severity is per endpoint, escalated to CRITICAL when the response body itself contains credentials |
| `actuator_exploitation` | CRITICAL–MEDIUM | Emitted by the same check once passive discovery finds a live actuator. Downloads a heap dump (CRITICAL) and POSTs write probes: any status but 405 counts as accepted and takes the probe's own severity — CRITICAL for env write and shutdown, HIGH for logger override, refresh and restart. A 405 is the only MEDIUM: the endpoint exists but refuses the method. Shutdown is only attempted after another write has already succeeded |

### Teleport / Machine Identity

| Check | Severity | What It Detects |
|-------|----------|----------------|
| `teleport_proxy_discovery` | MEDIUM | Teleport `/webapi/ping` reachable on the target host, leaking cluster name and version. Not MCP-T28 (that is role escalation through an MCP tool). OWASP MCP07, same bucket as `actuator_probe`: an unauthenticated discovery endpoint |
| `teleport_cert_validation` | HIGH | Teleport proxy serving a self-signed certificate |
| `teleport_app_enumeration` | HIGH | MCP applications registered in Teleport, enumerable from outside |
| `tbot_credential_exposure` | HIGH | tbot output secrets (`tbot-out`, `tbot-kube`) mounted into non-tbot pods. In-cluster only — returns immediately without a service-account token |
| `teleport_bot_overprivilege` | HIGH | ClusterRoleBindings that bind a `tbot`/`teleport` service account to `cluster-admin`, `admin` or `edit`. Only those three role names are matched, so a custom role with equivalent privilege is not flagged. In-cluster only, same precondition |
| `teleport_lab_bot_theft` | CRITICAL–INFO | Deep probe. Chains read-tbot-secret → replay stolen identity → check session binding against the Camazotz lab tools; self-skips unless those tools are present |
| `teleport_lab_role_escalation` | CRITICAL–INFO | Deep probe. Chains read-roles → request escalation → attempt a privileged operation |
| `teleport_lab_cert_replay` | CRITICAL–INFO | Deep probe. Chains fetch-expired-cert → replay → check replay detection. MEDIUM when the replay is only reported as first use |

The lab chains emit INFO when the defense held (nullfield denial, human-approval
hold, replay detection). INFO carries no risk weight — it records that the
attack path was exercised and blocked, which is not the same as not testing it.

---

## Transport & Aggregate Checks

| Check | Severity | What It Detects |
|-------|----------|----------------|
| `auth` | HIGH | Unauthenticated MCP/tool-server initialize accepted. Emitted by the enumerator during connection, not by a check, so it appears in reports without a corresponding entry in the progress count |
| `init` | HIGH | Handshake failed. A JSON-RPC error (e.g. `-32001 identity verification failed`) names the code and message. No reply at all is still "No response to MCP initialize". Enumerator, not the check inventory |
| `differential` | CRITICAL–MEDIUM | Tool surface changed since `--baseline`. Description or schema drift on a previously approved tool is CRITICAL (MCP-T03 rug pull). A tool added or removed since the baseline is MEDIUM. Silent when the inventory matches. Uses the full enumerated catalog even under `--fast`. Not in the progress count — post-scan, like `auth` |
| `sse_security` | HIGH–MEDIUM | Unauthenticated SSE stream, CORS misconfiguration, cross-origin POST |
| `dpop_not_enforced` | MEDIUM | Request accepted with no DPoP proof — a stolen bearer token replays without the paired key (RFC 9449 §7). Plain bearer auth is reported as MEDIUM so it stays visible without tripping default `--fail-on high` CI; a DPoP-enforcing server accepting malformed or unbound proofs stays HIGH. MCP-T43 |
| `dpop_header_not_validated` | HIGH | A malformed DPoP header is accepted, so the proof is decorative (RFC 9449 §7.1). MCP-T43 |
| `dpop_binding_not_enforced` | HIGH | Proof accepted without `htm`/`htu`, so it replays against any endpoint (RFC 9449 §4.2). MCP-T43 |
| `multi_vector` | CRITICAL | 2+ dangerous vulnerability categories active on one server. A category counts only if it has a finding at **MEDIUM or above** — a CRITICAL claim should not rest on evidence we ourselves graded LOW |
| `attack_chains` (finding: `attack_chain`) | CRITICAL | Linked vulnerability pairs (e.g. `input_sanitization → code_execution`), subject to the same MEDIUM floor as `multi_vector` |

### DPoP Enforcement (RFC 9449)

Runs only when a JWT is present and only on HTTP-family transports, against the
resolved MCP endpoint using the session's own auth headers — so a finding means
the live authenticated path is unprotected. Stdio is skipped; it has no header layer.

Each probe sends a single `tools/list` request, so none of them invokes a tool
and `--no-invoke` does not suppress them.

| Probe | Finding | Severity | Meaning |
|-------|---------|----------|---------|
| `dpop_no_header` | `dpop_not_enforced` | MEDIUM | Request accepted with no proof; a stolen bearer token replays without the paired key (§7) |
| `dpop_malformed` | `dpop_header_not_validated` | HIGH | A malformed proof is accepted, so the header is decorative (§7.1) |
| `dpop_missing_binding` | `dpop_binding_not_enforced` | HIGH | Proof accepted without `htm`/`htu`, so it replays against any endpoint (§4.2) |
