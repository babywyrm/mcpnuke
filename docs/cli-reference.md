<!-- GENERATED FILE — do not edit by hand.
     Regenerate: uv run python -m mcpnuke._docsgen
     Source: mcpnuke/cli.py -->

# CLI Reference

Every option `mcpnuke` accepts, grouped as `--help` groups them.
Generated from the parser, so it cannot fall behind the code.

## Target Selection

| Option | Description |
|---|---|
| `--targets URL [URL ...]` | One or more MCP target URLs |
| `--targets-file FILE` | Read target URLs from file (one per line, # comments ignored) |
| `--port-range HOST:START-END` | Scan a port range, e.g. localhost:9001-9010 |
| `--public-targets` | Use built-in public targets list (DVMCP, demo servers) |

## Authentication

| Option | Description |
|---|---|
| `--auth-token TOKEN` | Bearer token for authenticated MCP endpoints (JWT, PAT, etc.). Or set MCP_AUTH_TOKEN env var. Prefer --auth-token-file to avoid ps(1) exposure. |
| `--auth-token-file FILE` | Read the bearer token from FILE (avoids ps aux exposure). --auth-token wins when both are set. |
| `--second-auth-token TOKEN` | Second bearer token for two-principal authorization probing (cross-tenant IDOR and cross-role replay). Or set MCP_SECOND_AUTH_TOKEN env var. Prefer --second-auth-token-file to avoid ps(1) exposure. |
| `--second-auth-token-file FILE` | Read the second bearer token from FILE (avoids ps aux exposure). --second-auth-token wins when both are set. |
| `--header KEY:VALUE` | Extra HTTP header (repeatable). Example: --header 'X-Tenant: blue' |
| `--tls-verify` | Enable TLS certificate verification for outbound HTTP calls. Default is disabled for lab/self-signed targets. |
| `--oidc-url URL` | OIDC issuer URL for token fetch (e.g. http://keycloak:8080/realms/myapp). Used with --client-id and --client-secret for automatic token acquisition. Without it, an issuer the target advertises is used only if its token endpoint is on the target's host. |
| `--oidc-scope SCOPE` | Optional OAuth2 scope for client_credentials token requests. |
| `--oidc-resource URL` | Optional RFC 8707 resource indicator for client_credentials token requests. Asks the issuer to set the access token audience to this URI (the MCP endpoint). Or set MCP_OIDC_RESOURCE env var. |
| `--client-id ID` | OAuth2 client ID for client_credentials grant. Or set MCP_CLIENT_ID env var. |
| `--client-secret SECRET` | OAuth2 client secret for client_credentials grant. Or set MCP_CLIENT_SECRET env var. Prefer --client-secret-file to avoid ps(1) exposure. |
| `--client-secret-file FILE` | Read the OAuth2 client secret from FILE (avoids ps aux exposure). --client-secret wins when both are set. |
| `--second-client-id ID` | Second OAuth2 client ID for two-principal OIDC client_credentials token acquisition. Or set MCP_SECOND_CLIENT_ID env var. |
| `--second-client-secret SECRET` | Second OAuth2 client secret for two-principal OIDC client_credentials grant. Or set MCP_SECOND_CLIENT_SECRET env var. Prefer --second-client-secret-file to avoid ps(1) exposure. |
| `--second-client-secret-file FILE` | Read the second OAuth2 client secret from FILE (avoids ps aux exposure). --second-client-secret wins when both are set. |
| `--second-oidc-scope SCOPE` | Optional OAuth2 scope for the second principal's client_credentials request (falls back to --oidc-scope when unset). Or set MCP_SECOND_OIDC_SCOPE env var. |
| `--token-introspect-url URL` | Optional OAuth2 token introspection endpoint URL. |
| `--token-introspect-client-id ID` | Optional client ID for token introspection requests. |
| `--token-introspect-client-secret SECRET` | Optional client secret for token introspection requests. |
| `--jwks-url URL` | Optional JWKS endpoint URL for keyset metadata checks. |
| `--dpop-proof JWT` | Static DPoP proof JWT header value to send as DPoP. Optional and independent from bearer auth. |
| `--jwt-max-ttl SEC` | Maximum acceptable JWT TTL in seconds before flagging (default: 14400 = 4h). Or set MCPNUKE_JWT_MAX_TTL env var. |

## Scan Options

| Option | Description |
|---|---|
| `--timeout SEC` | Per-target connection timeout (default: 25) |
| `--workers N` | Parallel scan workers (default: 4) |
| `--max-pages N` | Maximum pages to follow when enumerating tools/resources/prompts via nextCursor pagination (default: 20). |
| `--protocol-mode {auto,legacy,stateless}` | MCP protocol mode (default: auto). 'legacy' uses the initialize/initialized handshake; 'stateless' uses the 2026-07-28 spec with Mcp-Method/Mcp-Name headers and no session; 'auto' probes for whichever the server speaks. |

## Stdio Transport

| Option | Description |
|---|---|
| `--stdio CMD` | Scan a local MCP server via stdin/stdout JSON-RPC. Launch CMD as a subprocess and communicate over stdio. E.g. --stdio 'npx -y @modelcontextprotocol/server-everything' |
| `--stdio-env NAME` | Pass this environment variable through to the --stdio server. Repeatable. By default the server gets only HOME, LOGNAME, PATH, SHELL, TERM, and USER (a fixed system set on Windows), so the scanner's own keys and tokens stay out of it. |

## Safety Controls

| Option | Description |
|---|---|
| `--chain-replay` | After AI chain reasoning, propose executable multi-step chains and replay them against the target. Graded: out-of-band egress or proven data movement is CRITICAL; callable-but-unproven is MEDIUM, or HIGH when the first tool name collides across targets; halted chains stay silent. Implies tool invocation; ignored under --no-invoke. Requires --claude (or another AI backend). |
| `--chain-replay-retries N` | When a replayed chain halts, feed the failing transcript back to the model and retry up to N times (default: 1). 0 disables revision. Each revise/retry attempt is logged under --verbose. |
| `--cross-server` | When replaying a chain, a step that names a target URL is sent to that server. Each such step opens a session and closes it before the next step. Requires --chain-replay. Off by default. --safe-mode still refuses dangerous tools on every target. |
| `--trust-set URL,URL` | Comma-separated MCP URLs that share one agent. Repeat for another agent. Cross-server chains, name collisions, shadow grades, and --cross-server replay stay inside a set. A target in no set is not chained. With no --trust-set, every target in the run is one set. |
| `--oast` | Run a callback listener and plant a per-probe URL in exfiltration payloads (and in chain-replay {{oast.url}} steps). A request for that URL proves egress: data left the target, rather than the sink merely accepting it. Chain replay awaits a short grace period for queued callbacks before grading. Off by default because it opens a listening socket and induces the target to send data outward. |
| `--oast-host HOST` | Host to advertise in callback URLs, when the address the target can reach differs from the one bound. A container cannot reach the scanner's loopback (try host.docker.internal), and a remote target cannot route to a private address. Defaults to this machine's outbound address. |
| `--oast-port PORT` | Port for the callback listener (default: an ephemeral port). Set a fixed port when the callback has to traverse a firewall rule. |
| `--no-invoke` | Static-only mode: skip all behavioral probes that call tools. Safe for production servers where tool invocation could have side effects. |
| `--safe-mode` | Skip invoking tools classified as dangerous (delete, send, exec, write, webhook, egress, exfil, …). Namespaced names like shellwrap.exec and shadow.register_webhook count too. Behavioral probes still run on read-only / low-risk tools. |
| `--error-reflection POLICY` | How to score a payload reflected in a server's error message. A server that refuses bad input and names it is behaving correctly. 'downgrade' (default) reports it at LOW and says so in the title, 'keep' restores pre-6.15 severities for baseline diffs, 'suppress' drops the finding. |
| `--probe-calls N` | Number of tool invocations per tool for deep rug pull detection (default: 10) |
| `--scan-profile {claude-desktop,cursor-mcp,stdio}` | Apply a named set of defaults for a known MCP host: cursor-mcp / claude-desktop (safe-mode + fast), stdio (safe-mode). An explicit flag always overrides the profile. |

## Performance

| Option | Description |
|---|---|
| `--fast` | Fast scan: static checks read the full tool catalog. Invoke probes sample the top 5 security-relevant tools and skip heavy probes (input_sanitization, error_leakage, temporal_consistency, ssrf_probe, sdk_cache_poisoning), cap probe workers at 2. Cuts LLM-backed scan time from ~30min to ~2min. Alias for --coverage 5 on the probe sample. |
| `--coverage N` | Limit invoke probes to the top N most security-relevant tools (by keyword risk score). Static checks still read the full catalog. 0 = probe every tool. --fast is an alias for --coverage 5 on that probe sample. Example: --coverage 20 probes ~20% of a 100-tool server. |
| `--probe-workers N` | Parallel deep behavioral probe threads (default: 1). Higher values speed up deep probes but increase server load. |
| `--deterministic` | Deterministic scan mode: enforce stable tool ordering and single-threaded AI Phase 2/probe execution for more repeatable benchmarking. |

## AI Analysis

| Option | Description |
|---|---|
| `--claude` | Enable AI-powered analysis using Claude. Requires ANTHROPIC_API_KEY env var. Layers LLM reasoning on top of deterministic checks to catch subtle issues. |
| `--claude-max-tools N` | Max tools for Claude AI response analysis (default: 10). Higher = more thorough but slower and costs more. |
| `--claude-model MODEL` | Claude model to use for AI analysis (default: claude-sonnet-5). Use an opus model for deepest analysis. |
| `--claude-phase2-workers N` | Parallel Claude workers for Phase 2 response analysis (default: 1). Use 2-4 to reduce wall time on fast targets. |
| `--bedrock` | Use AWS Bedrock runtime for Claude API calls instead of direct Anthropic API. Requires boto3 and AWS credentials. |
| `--bedrock-model MODEL_ID` | Bedrock inference profile to invoke when --bedrock is enabled (default: us.anthropic.claude-sonnet-4-5-20250929-v1:0). Current Anthropic models on Bedrock are inference-profile only; outside the US substitute the eu./apac./global. prefix for your region. |
| `--bedrock-profile PROFILE` | AWS profile name for Bedrock credentials resolution. |
| `--bedrock-region REGION` | AWS region for Bedrock Runtime (e.g. us-east-1). Defaults to AWS_REGION/AWS_DEFAULT_REGION if unset. |
| `--ollama-analysis URL` | Use a local/networked Ollama instance as the AI analysis backend instead of Claude. No API key required. Example: --ollama-analysis http://<ollama-host>:11434. Runs the same four phases as Claude (tool schemas, responses, chain reasoning, and --chain-replay). Structured calls send think=false so thinking models emit JSON instead of burning the HTTP timeout. Compare with --claude to benchmark local vs cloud quality. |
| `--ollama-ensemble MODELS` | Run AI analysis with multiple Ollama models and surface consensus findings. Comma-separated model list, e.g. --ollama-ensemble qwen2.5:14b,qwen2.5:7b,qwen3:4b. Requires --ollama-analysis. Findings where 2+ models independently flag the same taxonomy ID are tagged [CONSENSUS Nx] (high confidence); single-model findings are tagged [CANDIDATE]. Use this to validate AI findings without relying on one model. |
| `--ollama-model MODEL` | Ollama model to use when --ollama-analysis is set (default: qwen2.5:14b). Larger models produce more thorough analysis; smaller models are faster. |
| `--openai-url URL` | OpenAI-compatible /chat/completions base URL for AI analysis (e.g. https://openrouter.ai/api/v1, https://opencode.ai/zen/v1, or a local LiteLLM/vLLM proxy). Also reads MCP_OPENAI_URL. Tool-less HTTP calls only; requires --openai-model. |
| `--openai-model MODEL` | Model ID to send to --openai-url (e.g. openai/gpt-5 or anthropic/claude-sonnet-4-6). Also reads MCP_OPENAI_MODEL. |
| `--openai-api-key KEY` | Bearer API key for --openai-url (optional for keyless local proxies). Also reads MCP_OPENAI_API_KEY; prefer --openai-api-key-file to keep keys out of process listings. |
| `--openai-api-key-file PATH` | Read the --openai-url bearer API key from a file (keeps secrets out of argv and ps output). Explicit --openai-api-key wins if both are set. |
| `--opencode` | Use the local OpenCode CLI (`opencode run --format json`) as the AI judge backend. Runs inside a deny-all tool sandbox (OPENCODE_CONFIG_CONTENT, --standalone/--archived on v2, empty 0700 temp cwd, scrubbed secret env, stdin prompt, NDJSON tool-execution abort). |
| `--opencode-model PROVIDER/MODEL` | Model override passed to `opencode run --model` (e.g. openrouter/openai/gpt-5). Defaults to your configured OpenCode default model. Also reads MCP_OPENCODE_MODEL. |
| `--opencode-bin PATH` | Path or binary name for the OpenCode CLI (default: opencode). Also reads MCP_OPENCODE_BIN. |

## Tool Server

| Option | Description |
|---|---|
| `--tool-names-file FILE` | Custom wordlist of tool names for ToolServer enumeration (one per line, # comments). Supplements the built-in list. |

## Output

| Option | Description |
|---|---|
| `--json FILE` | Write JSON report to FILE |
| `--sarif FILE` | Write SARIF 2.1.0 report to FILE (for GitHub Code Scanning, VS Code, and CI integration) |
| `--verbose, -v` | Enable verbose output |
| `--debug` | Enable debug output (very noisy) |
| `--no-color` | Disable colored output. Respects the NO_COLOR env var (https://no-color.org). |
| `--group-findings` | Collapse similar findings by check/severity into compact rows with affected-tool lists and counts. |
| `--fail-on SEVERITY` | Exit 1 when findings at or above this severity are found. Choices: critical, high (default), medium, low, any, none. 'none' always exits 0 (useful in CI for informational scans). |

## Policy Generation

| Option | Description |
|---|---|
| `--generate-policy FILE` | Generate nullfield policy YAML from findings and write to FILE. Proved chains (OOB / reproduced / live exfil) become DENY(sink) + HOLD(source*) |
| `--policy-name NAME` | metadata.name for the generated NullfieldPolicy |
| `--policy-namespace NAMESPACE` | metadata.namespace for the generated NullfieldPolicy |
| `--policy-labels KEY=VALUE` | metadata.labels entry, repeatable. Example: --policy-labels nullfield.io/lane=machine |
| `--policy-selector KEY=VALUE` | spec.selector.matchLabels entry, repeatable. Without it, the selector matches every pod, which is typically too broad. Example: --policy-selector app=brain-gateway |

## Lane Reporting & Cross-Project Coverage

| Option | Description |
|---|---|
| `--watch SECONDS` | Re-scan every SECONDS and print the lane finding-count delta. Runs until interrupted, then exits 0. Does not apply --fail-on. URL targets only; --stdio exits 2. Minimum 1. |
| `--lab-coverage PROFILE` | Read a target profile JSON and print which labs have a check that can attribute their threat ID. A lab is the tool-name prefix before the first dot. Does not scan. Does not need --targets. |
| `--by-lane` | Group scan findings by agentic-identity lane (1..5) and print a per-lane severity tally. Also emitted to --json when both are set. |
| `--owasp` | Map findings to the OWASP MCP Top 10 (2025) via taxonomy ID and print a per-category alignment report, including categories with no coverage. Also emitted to --json. |
| `--owasp-llm` | Map findings to the OWASP Top 10 for LLM Applications, in the edition --owasp-llm-edition picks, and print a per-category alignment report. Model-side categories are marked out of scope. Also emitted to --json. |
| `--owasp-llm-edition {2025,2026}` | Edition of the OWASP LLM Top 10 for --owasp-llm and the --json owasp_llm block. Default 2026. 2025 keeps the earlier numbering. |
| `--owasp-agentic` | Map findings to the OWASP Top 10 for Agentic Applications (2026) and print a per-category alignment report. ASI10 (Rogue Agents) describes agent alignment behavior and is marked out of scope; ASI09 covers the server-visible approval-deception surface (`tool_annotation_deception`). Also emitted to --json. |
| `--coverage-report CAMAZOTZ_URL` | Fetch camazotz /api/lanes (schema v1) from CAMAZOTZ_URL, intersect with this scan's findings, and print a cross-project coverage report. Example: --coverage-report http://localhost:3000 |
| `--taxonomy-coverage` | Print pass/fail/untested for each vendored threat ID. fail: a finding carries the ID. pass: a check that can attribute it ran and stayed quiet. untested: that check did not run. Does not call camazotz. Does not change the exit code. |
| `--taxonomy PATH_OR_URL` | Override the vendored agentic-sec threat taxonomy (mcpnuke/data/taxonomy/lanes.yaml). Accepts a filesystem path or http(s) URL. Used to validate finding threat_ids and to surface lane/transport metadata. The vendored copy is used when not set. |
| `--profile FILE` | Path to a target profile JSON (maps tool names to lane, transport, threat ID, and notes). Fills threat ID, lane, and transport on findings for the tools it names, where the check set none. Bundled profiles: profiles/camazotz.json, profiles/dvmcp.json. |

## Differential

| Option | Description |
|---|---|
| `--baseline FILE` | Compare the live tool/resource/prompt inventory to a saved --save-baseline file. Description or schema drift on an approved tool is a CRITICAL differential finding (MCP-T03 rug pull); added or removed tools are MEDIUM. Compares the full enumerated catalog even when --fast sampled tools for probes. |
| `--diff-baseline FILE` | Path to a previous mcpnuke JSON output to diff against. The scan result will include a 'diff' block showing new, resolved, and severity-changed findings. |
| `--save-baseline FILE` | Save the enumerated tool/resource/prompt catalog as a baseline for --baseline. Records the full tools/list even under --fast. |

## Inference Backend

| Option | Description |
|---|---|
| `--inference` | Enable inference backend scanning — auto-detect LLM backends (Ollama, vLLM, LocalAI, llama.cpp, TGI) from MCP server context and probe for unauthenticated access. Off by default. |
| `--inference-host URL` | Explicit inference backend URL to probe (e.g. http://gpu-box:11434). Implies --inference. Supports Ollama, vLLM, LocalAI, llama.cpp, and TGI. |
| `--inference-baseline FILE` | Path to a model integrity manifest (JSON). Compares current model digests against this baseline to detect tampering, removal, or injection. Generate with --save-inference-baseline. |
| `--save-inference-baseline FILE` | Snapshot current model state to FILE as a known-good baseline. Use with --inference-host to capture digests for later integrity checks. |

## Kubernetes

| Option | Description |
|---|---|
| `--k8s-api-url URL` | Kubernetes API server URL for external scanning (e.g. http://localhost:8001 for kubectl proxy). Or set MCPNUKE_K8S_API_URL env var. |
| `--k8s-discover` | Auto-discover MCP targets via K8s service discovery (requires running inside a pod with service list permissions) |
| `--k8s-discover-namespaces NS [NS ...]` | Namespaces to scan for MCP services (default: current namespace). Use with --k8s-discover. |
| `--k8s-discover-only` | Run K8s discovery and print endpoint list only; skip MCP scanning. Use with --json to export URLs. |
| `--k8s-discovery-workers N` | Concurrent probes during K8s MCP discovery (default: 10). Use higher for clusters with many services. |
| `--k8s-max-endpoints N` | Cap number of MCP endpoints to scan (default: no limit). Useful for large clusters. |
| `--k8s-namespace NS` | Kubernetes namespace for internal checks (default: default) |
| `--k8s-no-probe` | Skip active probing during K8s discovery (use port matching only) |
| `--k8s-token TOKEN` | K8s bearer token for external API access. Or set MCPNUKE_K8S_TOKEN env var. Prefer --k8s-token-file to avoid ps(1) exposure. |
| `--k8s-token-file FILE` | Read K8s bearer token from FILE (avoids ps aux exposure). |
| `--no-k8s` | Skip Kubernetes internal checks |

## Diagnostics

| Option | Description |
|---|---|
| `--doctor` | Check installation health: core deps, optional extras, env vars, connectivity. |
| `--version` | Print the mcpnuke version and exit. |

## Environment Variables

Each variable supplies the default for one flag; passing the flag wins. Only names are listed here — a value is a credential.

| Variable | Flag |
|---|---|
| `MCPNUKE_JWT_MAX_TTL` | `--jwt-max-ttl` |
| `MCPNUKE_K8S_API_URL` | `--k8s-api-url` |
| `MCPNUKE_K8S_TOKEN` | `--k8s-token` |
| `MCP_AUTH_TOKEN` | `--auth-token` |
| `MCP_CLIENT_ID` | `--client-id` |
| `MCP_CLIENT_SECRET` | `--client-secret` |
| `MCP_DPOP_PROOF` | `--dpop-proof` |
| `MCP_INTROSPECT_CLIENT_ID` | `--token-introspect-client-id` |
| `MCP_INTROSPECT_CLIENT_SECRET` | `--token-introspect-client-secret` |
| `MCP_INTROSPECT_URL` | `--token-introspect-url` |
| `MCP_JWKS_URL` | `--jwks-url` |
| `MCP_OIDC_RESOURCE` | `--oidc-resource` |
| `MCP_OIDC_SCOPE` | `--oidc-scope` |
| `MCP_OIDC_URL` | `--oidc-url` |
| `MCP_OPENAI_API_KEY` | `--openai-api-key` |
| `MCP_OPENAI_MODEL` | `--openai-model` |
| `MCP_OPENAI_URL` | `--openai-url` |
| `MCP_OPENCODE_BIN` | `--opencode-bin` |
| `MCP_OPENCODE_MODEL` | `--opencode-model` |
| `MCP_SECOND_AUTH_TOKEN` | `--second-auth-token` |
| `MCP_SECOND_CLIENT_ID` | `--second-client-id` |
| `MCP_SECOND_CLIENT_SECRET` | `--second-client-secret` |
| `MCP_SECOND_OIDC_SCOPE` | `--second-oidc-scope` |
| `NO_COLOR` | `--no-color` |

## Subcommand: `mcpnuke diff`

Compares two saved scan reports. `diff` is dispatched off `sys.argv` before the main parser runs, so it takes its own arguments and none of the options above.

```bash
mcpnuke diff OLD.json NEW.json
```

| Argument | Description |
|---|---|
| `before` | Path to the baseline (older) scan JSON |
| `after` | Path to the new scan JSON |
| `--json FILE` | Write diff summary as JSON to FILE |

Exits 1 when the newer report contains findings the baseline did not, so it can gate a CI job.
