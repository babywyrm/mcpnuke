"""CLI argument parsing."""

import argparse
import os
import re
import sys
from pathlib import Path

from mcpnuke import __version__
from mcpnuke.core.constants import DEFAULT_BEDROCK_MODEL, DEFAULT_CLAUDE_MODEL
from mcpnuke.reporting.owasp import LLM_EDITIONS

# argparse exposes no public name for the object add_argument_group returns,
# so alias the real one here rather than weakening the helpers to Any.
ArgumentGroup = argparse._ArgumentGroup

# Env vars for auth tokens (alternatives to --auth-token / --second-auth-token)
AUTH_TOKEN_ENV = "MCP_AUTH_TOKEN"
SECOND_AUTH_TOKEN_ENV = "MCP_SECOND_AUTH_TOKEN"

# Built-in public targets (DVMCP, demo servers — run locally)
PUBLIC_TARGETS_FILE = Path(__file__).parent / "data" / "public_targets.txt"

# Named sets of flag defaults, selected with --profile. A profile only fills a
# flag the user left at its parser default; an explicit flag always wins. Keys
# are argparse dests; test_scan_profiles asserts they are all real.
SCAN_PROFILES: dict[str, dict[str, object]] = {
    # A server your MCP client is configured to use — scan it hard but never
    # fire a destructive tool at something you actually run against.
    "cursor-mcp": {"safe_mode": True, "fast": True},
    "claude-desktop": {"safe_mode": True, "fast": True},
    # A local stdio process: no HTTP auth boundary, so keep it safe but let
    # the full catalog get probed.
    "stdio": {"safe_mode": True},
}


def _positive_int(v: str) -> int:
    """argparse type: accept a positive int, reject zero and negatives."""
    val = int(v)
    if val < 1:
        raise argparse.ArgumentTypeError(f"must be >= 1, got {val}")
    return val


def _positive_int_or_zero(v: str) -> int:
    """argparse type: accept non-negative int, reject negatives."""
    val = int(v)
    if val < 0:
        raise argparse.ArgumentTypeError(f"--coverage must be >= 0, got {val}")
    return val


def expand_port_range(spec: str) -> list[str]:
    m = re.match(r"^(.+):(\d+)-(\d+)$", spec)
    if not m:
        raise ValueError(f"Invalid port range spec: {spec!r}")
    host, start, end = m.group(1), int(m.group(2)), int(m.group(3))
    if end < start:
        raise ValueError(f"End port {end} < start port {start}")
    return [f"http://{host}:{p}" for p in range(start, end + 1)]


def _add_target_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--targets",
        nargs="+",
        metavar="URL",
        help="One or more MCP target URLs",
    )
    group.add_argument(
        "--targets-file",
        metavar="FILE",
        help="Read target URLs from file (one per line, # comments ignored)",
    )
    group.add_argument(
        "--port-range",
        metavar="HOST:START-END",
        help="Scan a port range, e.g. localhost:9001-9010",
    )
    group.add_argument(
        "--public-targets",
        action="store_true",
        help="Use built-in public targets list (DVMCP, demo servers)",
    )


def _add_auth_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--auth-token",
        metavar="TOKEN",
        default=os.environ.get(AUTH_TOKEN_ENV) or None,
        help="Bearer token for authenticated MCP endpoints (JWT, PAT, etc.). "
        f"Or set {AUTH_TOKEN_ENV} env var. "
        "Prefer --auth-token-file to avoid ps(1) exposure.",
    )
    group.add_argument(
        "--auth-token-file",
        metavar="FILE",
        default=None,
        help="Read the bearer token from FILE (avoids ps aux exposure). "
        "--auth-token wins when both are set.",
    )
    group.add_argument(
        "--second-auth-token",
        metavar="TOKEN",
        default=os.environ.get(SECOND_AUTH_TOKEN_ENV) or None,
        help="Second bearer token for two-principal authorization probing "
        "(cross-tenant IDOR and cross-role replay). "
        f"Or set {SECOND_AUTH_TOKEN_ENV} env var. "
        "Prefer --second-auth-token-file to avoid ps(1) exposure.",
    )
    group.add_argument(
        "--second-auth-token-file",
        metavar="FILE",
        default=None,
        help="Read the second bearer token from FILE (avoids ps aux exposure). "
        "--second-auth-token wins when both are set.",
    )
    group.add_argument(
        "--header",
        action="append",
        metavar="KEY:VALUE",
        help="Extra HTTP header (repeatable). Example: --header 'X-Tenant: blue'",
    )
    group.add_argument(
        "--tls-verify",
        action="store_true",
        help="Enable TLS certificate verification for outbound HTTP calls. "
        "Default is disabled for lab/self-signed targets.",
    )
    group.add_argument(
        "--oidc-url",
        metavar="URL",
        default=os.environ.get("MCP_OIDC_URL") or None,
        help="OIDC issuer URL for token fetch (e.g. http://keycloak:8080/realms/myapp). "
        "Used with --client-id and --client-secret for automatic token acquisition. "
        "Without it, an issuer the target advertises is used only if its token "
        "endpoint is on the target's host.",
    )
    group.add_argument(
        "--oidc-scope",
        metavar="SCOPE",
        default=os.environ.get("MCP_OIDC_SCOPE") or None,
        help="Optional OAuth2 scope for client_credentials token requests.",
    )
    group.add_argument(
        "--oidc-resource",
        metavar="URL",
        default=os.environ.get("MCP_OIDC_RESOURCE") or None,
        help="Optional RFC 8707 resource indicator for client_credentials "
        "token requests. Asks the issuer to set the access token audience "
        "to this URI (the MCP endpoint). Or set MCP_OIDC_RESOURCE env var.",
    )
    group.add_argument(
        "--client-id",
        metavar="ID",
        default=os.environ.get("MCP_CLIENT_ID") or None,
        help="OAuth2 client ID for client_credentials grant. Or set MCP_CLIENT_ID env var.",
    )
    group.add_argument(
        "--client-secret",
        metavar="SECRET",
        default=os.environ.get("MCP_CLIENT_SECRET") or None,
        help="OAuth2 client secret for client_credentials grant. Or set MCP_CLIENT_SECRET env var. "
        "Prefer --client-secret-file to avoid ps(1) exposure.",
    )
    group.add_argument(
        "--client-secret-file",
        metavar="FILE",
        default=None,
        help="Read the OAuth2 client secret from FILE (avoids ps aux exposure). "
        "--client-secret wins when both are set.",
    )
    group.add_argument(
        "--second-client-id",
        metavar="ID",
        default=os.environ.get("MCP_SECOND_CLIENT_ID") or None,
        help="Second OAuth2 client ID for two-principal OIDC client_credentials "
        "token acquisition. Or set MCP_SECOND_CLIENT_ID env var.",
    )
    group.add_argument(
        "--second-client-secret",
        metavar="SECRET",
        default=os.environ.get("MCP_SECOND_CLIENT_SECRET") or None,
        help="Second OAuth2 client secret for two-principal OIDC client_credentials "
        "grant. Or set MCP_SECOND_CLIENT_SECRET env var. "
        "Prefer --second-client-secret-file to avoid ps(1) exposure.",
    )
    group.add_argument(
        "--second-client-secret-file",
        metavar="FILE",
        default=None,
        help="Read the second OAuth2 client secret from FILE (avoids ps aux exposure). "
        "--second-client-secret wins when both are set.",
    )
    group.add_argument(
        "--second-oidc-scope",
        metavar="SCOPE",
        default=os.environ.get("MCP_SECOND_OIDC_SCOPE") or None,
        help="Optional OAuth2 scope for the second principal's client_credentials "
        "request (falls back to --oidc-scope when unset). "
        "Or set MCP_SECOND_OIDC_SCOPE env var.",
    )
    group.add_argument(
        "--token-introspect-url",
        metavar="URL",
        default=os.environ.get("MCP_INTROSPECT_URL") or None,
        help="Optional OAuth2 token introspection endpoint URL.",
    )
    group.add_argument(
        "--token-introspect-client-id",
        metavar="ID",
        default=os.environ.get("MCP_INTROSPECT_CLIENT_ID") or None,
        help="Optional client ID for token introspection requests.",
    )
    group.add_argument(
        "--token-introspect-client-secret",
        metavar="SECRET",
        default=os.environ.get("MCP_INTROSPECT_CLIENT_SECRET") or None,
        help="Optional client secret for token introspection requests.",
    )
    group.add_argument(
        "--jwks-url",
        metavar="URL",
        default=os.environ.get("MCP_JWKS_URL") or None,
        help="Optional JWKS endpoint URL for keyset metadata checks.",
    )
    group.add_argument(
        "--dpop-proof",
        metavar="JWT",
        default=os.environ.get("MCP_DPOP_PROOF") or None,
        help="Static DPoP proof JWT header value to send as DPoP. "
        "Optional and independent from bearer auth.",
    )
    group.add_argument(
        "--jwt-max-ttl",
        type=int,
        default=int(os.environ.get("MCPNUKE_JWT_MAX_TTL", "14400")),
        metavar="SEC",
        help="Maximum acceptable JWT TTL in seconds before flagging (default: 14400 = 4h). "
        "Or set MCPNUKE_JWT_MAX_TTL env var.",
    )


def _add_scan_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--timeout",
        type=float,
        default=25.0,
        metavar="SEC",
        help="Per-target connection timeout (default: 25)",
    )
    group.add_argument(
        "--workers",
        type=int,
        default=4,
        metavar="N",
        help="Parallel scan workers (default: 4)",
    )
    group.add_argument(
        "--max-pages",
        type=int,
        default=20,
        metavar="N",
        help="Maximum pages to follow when enumerating tools/resources/prompts "
        "via nextCursor pagination (default: 20).",
    )
    group.add_argument(
        "--protocol-mode",
        choices=["auto", "legacy", "stateless"],
        default="auto",
        help="MCP protocol mode (default: auto). 'legacy' uses the "
        "initialize/initialized handshake; 'stateless' uses the 2026-07-28 "
        "spec with Mcp-Method/Mcp-Name headers and no session; 'auto' probes "
        "for whichever the server speaks.",
    )


def _add_stdio_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--stdio",
        metavar="CMD",
        help="Scan a local MCP server via stdin/stdout JSON-RPC. "
        "Launch CMD as a subprocess and communicate over stdio. "
        "E.g. --stdio 'npx -y @modelcontextprotocol/server-everything'",
    )
    group.add_argument(
        "--stdio-env",
        metavar="NAME",
        action="append",
        default=[],
        help="Pass this environment variable through to the --stdio server. Repeatable. "
        "By default the server gets only HOME, LOGNAME, PATH, SHELL, TERM, and USER "
        "(a fixed system set on Windows), so the scanner's own keys and tokens stay out of it.",
    )


def _add_safety_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--chain-replay",
        action="store_true",
        help="After AI chain reasoning, propose executable multi-step chains and "
        "replay them against the target. Graded: out-of-band egress or proven "
        "data movement is CRITICAL; callable-but-unproven is MEDIUM, or HIGH "
        "when the first tool name collides across targets; halted "
        "chains stay silent. Implies tool invocation; ignored under "
        "--no-invoke. Requires --claude (or another AI backend).",
    )
    group.add_argument(
        "--chain-replay-retries",
        metavar="N",
        type=int,
        default=1,
        help="When a replayed chain halts, feed the failing transcript back to "
        "the model and retry up to N times (default: 1). 0 disables revision. "
        "Each revise/retry attempt is logged under --verbose.",
    )
    group.add_argument(
        "--cross-server",
        action="store_true",
        help="When replaying a chain, a step that names a target URL is sent "
        "to that server. Each such step opens a session and closes it before "
        "the next step. Requires --chain-replay. Off by default. "
        "--safe-mode still refuses dangerous tools on every target.",
    )
    group.add_argument(
        "--trust-set",
        action="append",
        metavar="URL,URL",
        help="Comma-separated MCP URLs that share one agent. Repeat for "
        "another agent. Cross-server chains, name collisions, shadow "
        "grades, and --cross-server replay stay inside a set. A target "
        "in no set is not chained. With no --trust-set, every target in "
        "the run is one set.",
    )
    group.add_argument(
        "--oast",
        action="store_true",
        help="Run a callback listener and plant a per-probe URL in exfiltration "
        "payloads (and in chain-replay {{oast.url}} steps). A request for that "
        "URL proves egress: data left the target, rather than the sink merely "
        "accepting it. Chain replay awaits a short grace period for queued "
        "callbacks before grading. Off by default because it opens a listening "
        "socket and induces the target to send data outward.",
    )
    group.add_argument(
        "--oast-host",
        metavar="HOST",
        default=None,
        help="Host to advertise in callback URLs, when the address the target "
        "can reach differs from the one bound. A container cannot reach the "
        "scanner's loopback (try host.docker.internal), and a remote target "
        "cannot route to a private address. Defaults to this machine's "
        "outbound address.",
    )
    group.add_argument(
        "--oast-port",
        metavar="PORT",
        type=int,
        default=0,
        help="Port for the callback listener (default: an ephemeral port). Set "
        "a fixed port when the callback has to traverse a firewall rule.",
    )
    group.add_argument(
        "--no-invoke",
        action="store_true",
        help="Static-only mode: skip all behavioral probes that call tools. "
        "Safe for production servers where tool invocation could have side effects.",
    )
    group.add_argument(
        "--safe-mode",
        action="store_true",
        help="Skip invoking tools classified as dangerous (delete, send, exec, "
        "write, webhook, egress, exfil, …). Namespaced names like "
        "shellwrap.exec and shadow.register_webhook count too. Behavioral "
        "probes still run on read-only / low-risk tools.",
    )
    group.add_argument(
        "--error-reflection",
        metavar="POLICY",
        default="downgrade",
        choices=["downgrade", "keep", "suppress"],
        help="How to score a payload reflected in a server's error message. A "
        "server that refuses bad input and names it is behaving correctly. "
        "'downgrade' (default) reports it at LOW and says so in the title, "
        "'keep' restores pre-6.15 severities for baseline diffs, 'suppress' "
        "drops the finding.",
    )
    group.add_argument(
        "--probe-calls",
        type=int,
        default=10,
        metavar="N",
        help="Number of tool invocations per tool for deep rug pull detection (default: 10)",
    )
    group.add_argument(
        "--scan-profile",
        choices=sorted(SCAN_PROFILES),
        default=None,
        help="Apply a named set of defaults for a known MCP host: "
        "cursor-mcp / claude-desktop (safe-mode + fast), stdio (safe-mode). "
        "An explicit flag always overrides the profile.",
    )


def _add_performance_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--fast",
        action="store_true",
        # The probe list must name exactly mcpnuke.checks.FAST_SKIP_CHECKS.
        # Generating docs/cli-reference.md from this parser proves the document
        # matches --help; it does not prove --help matches behaviour, which is
        # how this list sat one probe behind the code. Guarded by
        # tests/test_docs_current.py::TestFastSkipHelp.
        help="Fast scan: static checks read the full tool catalog. Invoke "
        "probes sample the top 5 security-relevant tools and skip heavy "
        "probes (input_sanitization, error_leakage, temporal_consistency, "
        "ssrf_probe, sdk_cache_poisoning), cap probe workers at 2. Cuts "
        "LLM-backed scan time from ~30min to ~2min. Alias for --coverage 5 "
        "on the probe sample.",
    )
    group.add_argument(
        "--coverage",
        type=lambda v: _positive_int_or_zero(v),
        default=None,
        metavar="N",
        help="Limit invoke probes to the top N most security-relevant tools "
             "(by keyword risk score). Static checks still read the full "
             "catalog. 0 = probe every tool. --fast is an alias for "
             "--coverage 5 on that probe sample. "
             "Example: --coverage 20 probes ~20%% of a 100-tool server.",
    )
    group.add_argument(
        "--probe-workers",
        type=int,
        default=1,
        metavar="N",
        help="Parallel deep behavioral probe threads (default: 1). "
        "Higher values speed up deep probes but increase server load.",
    )
    group.add_argument(
        "--deterministic",
        action="store_true",
        help="Deterministic scan mode: enforce stable tool ordering and single-threaded "
        "AI Phase 2/probe execution for more repeatable benchmarking.",
    )


def _add_ai_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--claude",
        action="store_true",
        help="Enable AI-powered analysis using Claude. Requires ANTHROPIC_API_KEY env var. "
        "Layers LLM reasoning on top of deterministic checks to catch subtle issues.",
    )
    group.add_argument(
        "--claude-max-tools",
        type=int,
        default=10,
        metavar="N",
        help="Max tools for Claude AI response analysis (default: 10). "
        "Higher = more thorough but slower and costs more.",
    )
    group.add_argument(
        "--claude-model",
        metavar="MODEL",
        default=DEFAULT_CLAUDE_MODEL,
        help=f"Claude model to use for AI analysis (default: {DEFAULT_CLAUDE_MODEL}). "
        "Use an opus model for deepest analysis.",
    )
    group.add_argument(
        "--claude-phase2-workers",
        type=int,
        default=1,
        metavar="N",
        help="Parallel Claude workers for Phase 2 response analysis (default: 1). "
        "Use 2-4 to reduce wall time on fast targets.",
    )
    group.add_argument(
        "--bedrock",
        action="store_true",
        help="Use AWS Bedrock runtime for Claude API calls instead of direct Anthropic API. "
        "Requires boto3 and AWS credentials.",
    )
    group.add_argument(
        "--bedrock-model",
        metavar="MODEL_ID",
        default=DEFAULT_BEDROCK_MODEL,
        help=f"Bedrock inference profile to invoke when --bedrock is enabled "
        f"(default: {DEFAULT_BEDROCK_MODEL}). Current Anthropic models on "
        "Bedrock are inference-profile only; outside the US substitute the "
        "eu./apac./global. prefix for your region.",
    )
    group.add_argument(
        "--bedrock-profile",
        metavar="PROFILE",
        default=None,
        help="AWS profile name for Bedrock credentials resolution.",
    )
    group.add_argument(
        "--bedrock-region",
        metavar="REGION",
        default=None,
        help="AWS region for Bedrock Runtime (e.g. us-east-1). "
        "Defaults to AWS_REGION/AWS_DEFAULT_REGION if unset.",
    )
    group.add_argument(
        "--ollama-analysis",
        metavar="URL",
        default=None,
        help="Use a local/networked Ollama instance as the AI analysis backend instead of "
        "Claude. No API key required. Example: --ollama-analysis http://<ollama-host>:11434. "
        "Runs the same four phases as Claude (tool schemas, responses, chain reasoning, "
        "and --chain-replay). Structured calls send think=false so thinking models emit "
        "JSON instead of burning the HTTP timeout. Compare with --claude to benchmark "
        "local vs cloud quality.",
    )
    group.add_argument(
        "--ollama-ensemble",
        metavar="MODELS",
        default=None,
        help="Run AI analysis with multiple Ollama models and surface consensus findings. "
        "Comma-separated model list, e.g. --ollama-ensemble qwen2.5:14b,qwen2.5:7b,qwen3:4b. "
        "Requires --ollama-analysis. Findings where 2+ models independently flag the same "
        "taxonomy ID are tagged [CONSENSUS Nx] (high confidence); single-model findings "
        "are tagged [CANDIDATE]. Use this to validate AI findings without relying on one model.",
    )
    group.add_argument(
        "--ollama-model",
        metavar="MODEL",
        default="qwen2.5:14b",
        help="Ollama model to use when --ollama-analysis is set (default: qwen2.5:14b). "
        "Larger models produce more thorough analysis; smaller models are faster.",
    )
    group.add_argument(
        "--openai-url",
        metavar="URL",
        default=os.environ.get("MCP_OPENAI_URL"),
        help="OpenAI-compatible /chat/completions base URL for AI analysis "
        "(e.g. https://openrouter.ai/api/v1, https://opencode.ai/zen/v1, "
        "or a local LiteLLM/vLLM proxy). Also reads MCP_OPENAI_URL. "
        "Tool-less HTTP calls only; requires --openai-model.",
    )
    group.add_argument(
        "--openai-model",
        metavar="MODEL",
        default=os.environ.get("MCP_OPENAI_MODEL"),
        help="Model ID to send to --openai-url (e.g. openai/gpt-5 or "
        "anthropic/claude-sonnet-4-6). Also reads MCP_OPENAI_MODEL.",
    )
    group.add_argument(
        "--openai-api-key",
        metavar="KEY",
        default=os.environ.get("MCP_OPENAI_API_KEY"),
        help="Bearer API key for --openai-url (optional for keyless local proxies). "
        "Also reads MCP_OPENAI_API_KEY; prefer --openai-api-key-file to keep keys "
        "out of process listings.",
    )
    group.add_argument(
        "--openai-api-key-file",
        metavar="PATH",
        default=None,
        help="Read the --openai-url bearer API key from a file (keeps secrets out of "
        "argv and ps output). Explicit --openai-api-key wins if both are set.",
    )
    group.add_argument(
        "--opencode",
        action="store_true",
        help="Use the local OpenCode CLI (`opencode run --format json`) as the AI "
        "judge backend. Runs inside a deny-all tool sandbox (OPENCODE_CONFIG_CONTENT, "
        "--standalone/--archived on v2, empty 0700 temp cwd, scrubbed secret env, "
        "stdin prompt, NDJSON tool-execution abort).",
    )
    group.add_argument(
        "--opencode-model",
        metavar="PROVIDER/MODEL",
        default=os.environ.get("MCP_OPENCODE_MODEL"),
        help="Model override passed to `opencode run --model` (e.g. "
        "openrouter/openai/gpt-5). Defaults to your configured OpenCode default model. "
        "Also reads MCP_OPENCODE_MODEL.",
    )
    group.add_argument(
        "--opencode-bin",
        metavar="PATH",
        default=os.environ.get("MCP_OPENCODE_BIN", "opencode"),
        help="Path or binary name for the OpenCode CLI (default: opencode). "
        "Also reads MCP_OPENCODE_BIN.",
    )


def _add_tool_server_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--tool-names-file",
        metavar="FILE",
        help="Custom wordlist of tool names for ToolServer enumeration "
        "(one per line, # comments). Supplements the built-in list.",
    )


def _add_output_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--json",
        metavar="FILE",
        dest="json_out",
        help="Write JSON report to FILE",
    )
    group.add_argument(
        "--sarif",
        metavar="FILE",
        dest="sarif_out",
        help="Write SARIF 2.1.0 report to FILE (for GitHub Code Scanning, VS Code, and CI integration)",
    )
    group.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose output",
    )
    group.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug output (very noisy)",
    )
    group.add_argument(
        "--no-color",
        action="store_true",
        default=bool(os.environ.get("NO_COLOR")),
        help="Disable colored output. Respects the NO_COLOR env var (https://no-color.org).",
    )
    group.add_argument(
        "--group-findings",
        action="store_true",
        help="Collapse similar findings by check/severity into compact rows "
        "with affected-tool lists and counts.",
    )
    group.add_argument(
        "--fail-on",
        metavar="SEVERITY",
        default="high",
        choices=["critical", "high", "medium", "low", "any", "none"],
        help="Exit 1 when findings at or above this severity are found. "
             "Choices: critical, high (default), medium, low, any, none. "
             "'none' always exits 0 (useful in CI for informational scans).",
    )


def _add_policy_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--generate-policy",
        metavar="FILE",
        dest="policy_out",
        help=(
            "Generate nullfield policy YAML from findings and write to FILE. "
            "Proved chains (OOB / reproduced / live exfil) become DENY(sink) "
            "+ HOLD(source*)"
        ),
    )
    group.add_argument(
        "--policy-name",
        metavar="NAME",
        default="mcpnuke-recommended",
        help="metadata.name for the generated NullfieldPolicy",
    )
    group.add_argument(
        "--policy-namespace",
        metavar="NAMESPACE",
        default="",
        help="metadata.namespace for the generated NullfieldPolicy",
    )
    group.add_argument(
        "--policy-labels",
        metavar="KEY=VALUE",
        action="append",
        default=[],
        help="metadata.labels entry, repeatable. "
        "Example: --policy-labels nullfield.io/lane=machine",
    )
    group.add_argument(
        "--policy-selector",
        metavar="KEY=VALUE",
        action="append",
        default=[],
        help="spec.selector.matchLabels entry, repeatable. Without it, "
        "the selector matches every pod, which is typically too broad. "
        "Example: --policy-selector app=brain-gateway",
    )


def _add_lane_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--watch",
        type=_positive_int,
        metavar="SECONDS",
        default=None,
        help="Re-scan every SECONDS and print the lane finding-count delta. "
        "Runs until interrupted, then exits 0. Does not apply --fail-on. "
        "URL targets only; --stdio exits 2. Minimum 1.",
    )
    group.add_argument(
        "--lab-coverage",
        metavar="PROFILE",
        default=None,
        help="Read a target profile JSON and print which labs have a check "
        "that can attribute their threat ID. A lab is the tool-name prefix "
        "before the first dot. Does not scan. Does not need --targets.",
    )
    group.add_argument(
        "--by-lane",
        action="store_true",
        help="Group scan findings by agentic-identity lane (1..5) and print "
        "a per-lane severity tally. Also emitted to --json when both are set.",
    )
    group.add_argument(
        "--owasp",
        action="store_true",
        help="Map findings to the OWASP MCP Top 10 (2025) via taxonomy ID and "
        "print a per-category alignment report, including categories with no "
        "coverage. Also emitted to --json.",
    )
    group.add_argument(
        "--owasp-llm",
        action="store_true",
        help="Map findings to the OWASP Top 10 for LLM Applications, in the "
        "edition --owasp-llm-edition picks, and print a per-category alignment "
        "report. Model-side categories are marked out of scope. Also emitted "
        "to --json.",
    )
    group.add_argument(
        "--owasp-llm-edition",
        choices=LLM_EDITIONS,
        default="2026",
        help="Edition of the OWASP LLM Top 10 for --owasp-llm and the --json "
        "owasp_llm block. Default 2026. 2025 keeps the earlier numbering.",
    )
    group.add_argument(
        "--owasp-agentic",
        action="store_true",
        help="Map findings to the OWASP Top 10 for Agentic Applications (2026) "
        "and print a per-category alignment report. ASI10 (Rogue Agents) describes "
        "agent alignment behavior and is marked out of scope; ASI09 covers the "
        "server-visible approval-deception surface (`tool_annotation_deception`). "
        "Also emitted to --json.",
    )
    group.add_argument(
        "--coverage-report",
        metavar="CAMAZOTZ_URL",
        help="Fetch camazotz /api/lanes (schema v1) from CAMAZOTZ_URL, "
        "intersect with this scan's findings, and print a cross-project "
        "coverage report. Example: --coverage-report http://localhost:3000",
    )
    group.add_argument(
        "--taxonomy-coverage",
        action="store_true",
        help="Print pass/fail/untested for each vendored threat ID. "
        "fail: a finding carries the ID. pass: a check that can attribute "
        "it ran and stayed quiet. untested: that check did not run. "
        "Does not call camazotz. Does not change the exit code.",
    )
    group.add_argument(
        "--taxonomy",
        metavar="PATH_OR_URL",
        default=None,
        help="Override the vendored agentic-sec threat taxonomy "
        "(mcpnuke/data/taxonomy/lanes.yaml). Accepts a filesystem path or "
        "http(s) URL. Used to validate finding threat_ids and to surface "
        "lane/transport metadata. The vendored copy is used when not set.",
    )
    group.add_argument(
        "--profile",
        metavar="FILE",
        default=None,
        help="Path to a target profile JSON (maps tool names to lane, transport, "
             "threat ID, and notes). Fills threat ID, lane, and transport on findings "
             "for the tools it names, where the check set none. "
             "Bundled profiles: profiles/camazotz.json, profiles/dvmcp.json.",
    )


def _add_differential_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--baseline",
        metavar="FILE",
        help=(
            "Compare the live tool/resource/prompt inventory to a saved "
            "--save-baseline file. Description or schema drift on an approved "
            "tool is a CRITICAL differential finding (MCP-T03 rug pull); "
            "added or removed tools are MEDIUM. Compares the full enumerated "
            "catalog even when --fast sampled tools for probes."
        ),
    )
    group.add_argument(
        "--diff-baseline",
        metavar="FILE",
        default=None,
        help="Path to a previous mcpnuke JSON output to diff against. "
             "The scan result will include a 'diff' block showing new, "
             "resolved, and severity-changed findings.",
    )
    group.add_argument(
        "--save-baseline",
        metavar="FILE",
        help="Save the enumerated tool/resource/prompt catalog as a baseline "
             "for --baseline. Records the full tools/list even under --fast.",
    )


def _add_inference_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--inference",
        action="store_true",
        help="Enable inference backend scanning — auto-detect LLM backends "
        "(Ollama, vLLM, LocalAI, llama.cpp, TGI) from MCP server context "
        "and probe for unauthenticated access. Off by default.",
    )
    group.add_argument(
        "--inference-host",
        metavar="URL",
        default=None,
        help="Explicit inference backend URL to probe (e.g. http://gpu-box:11434). "
        "Implies --inference. Supports Ollama, vLLM, LocalAI, llama.cpp, and TGI.",
    )
    group.add_argument(
        "--inference-baseline",
        metavar="FILE",
        default=None,
        help="Path to a model integrity manifest (JSON). Compares current model "
        "digests against this baseline to detect tampering, removal, or injection. "
        "Generate with --save-inference-baseline.",
    )
    group.add_argument(
        "--save-inference-baseline",
        metavar="FILE",
        default=None,
        help="Snapshot current model state to FILE as a known-good baseline. "
        "Use with --inference-host to capture digests for later integrity checks.",
    )


def _add_k8s_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--k8s-api-url",
        metavar="URL",
        default=os.environ.get("MCPNUKE_K8S_API_URL") or None,
        help="Kubernetes API server URL for external scanning (e.g. http://localhost:8001 "
        "for kubectl proxy). Or set MCPNUKE_K8S_API_URL env var.",
    )
    group.add_argument(
        "--k8s-discover",
        action="store_true",
        help="Auto-discover MCP targets via K8s service discovery "
        "(requires running inside a pod with service list permissions)",
    )
    group.add_argument(
        "--k8s-discover-namespaces",
        nargs="+",
        metavar="NS",
        help="Namespaces to scan for MCP services (default: current namespace). "
        "Use with --k8s-discover.",
    )
    group.add_argument(
        "--k8s-discover-only",
        action="store_true",
        help="Run K8s discovery and print endpoint list only; skip MCP scanning. Use with --json to export URLs.",
    )
    group.add_argument(
        "--k8s-discovery-workers",
        type=int,
        default=10,
        metavar="N",
        help="Concurrent probes during K8s MCP discovery (default: 10). Use higher for clusters with many services.",
    )
    group.add_argument(
        "--k8s-max-endpoints",
        type=int,
        default=None,
        metavar="N",
        help="Cap number of MCP endpoints to scan (default: no limit). Useful for large clusters.",
    )
    group.add_argument(
        "--k8s-namespace",
        metavar="NS",
        default="default",
        help="Kubernetes namespace for internal checks (default: default)",
    )
    group.add_argument(
        "--k8s-no-probe",
        action="store_true",
        help="Skip active probing during K8s discovery (use port matching only)",
    )
    group.add_argument(
        "--k8s-token",
        metavar="TOKEN",
        default=os.environ.get("MCPNUKE_K8S_TOKEN") or None,
        help="K8s bearer token for external API access. "
        "Or set MCPNUKE_K8S_TOKEN env var. "
        "Prefer --k8s-token-file to avoid ps(1) exposure.",
    )
    group.add_argument(
        "--k8s-token-file",
        metavar="FILE",
        default=None,
        help="Read K8s bearer token from FILE (avoids ps aux exposure).",
    )
    group.add_argument(
        "--no-k8s",
        action="store_true",
        help="Skip Kubernetes internal checks",
    )


def _add_diagnostics_arguments(group: ArgumentGroup) -> None:
    group.add_argument(
        "--doctor",
        action="store_true",
        help="Check installation health: core deps, optional extras, env vars, connectivity.",
    )
    group.add_argument(
        "--version",
        action="version",
        version=f"mcpnuke {__version__}",
        # Which build produced a report decides whether a given check was still
        # emitting a known false positive when it ran. Without this there is no
        # way to ask.
        help="Print the mcpnuke version and exit.",
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI parser.

    Split out from parse_args so documentation generation can introspect the
    parser without consuming argv. Groups are declared in the order --help
    prints them, and every flag belongs to exactly one.
    """
    p = argparse.ArgumentParser(
        prog="mcpnuke",
        # argparse does not group the usage line, so the generated one lists all
        # 79 flags and pushes the first group heading 31 lines down.
        usage="mcpnuke [--targets URL ...] [options]",
        description="mcpnuke — MCP Red Teaming & Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_target_arguments(p.add_argument_group("Target Selection"))
    _add_auth_arguments(p.add_argument_group("Authentication"))
    _add_scan_arguments(p.add_argument_group("Scan Options"))
    _add_stdio_arguments(p.add_argument_group("Stdio Transport"))
    _add_safety_arguments(p.add_argument_group("Safety Controls"))
    _add_performance_arguments(p.add_argument_group("Performance"))
    _add_ai_arguments(p.add_argument_group("AI Analysis"))
    _add_tool_server_arguments(p.add_argument_group("Tool Server"))
    _add_output_arguments(p.add_argument_group("Output"))
    _add_policy_arguments(p.add_argument_group("Policy Generation"))
    _add_lane_arguments(p.add_argument_group("Lane Reporting & Cross-Project Coverage"))
    _add_differential_arguments(p.add_argument_group("Differential"))
    _add_inference_arguments(p.add_argument_group("Inference Backend"))
    _add_k8s_arguments(p.add_argument_group("Kubernetes"))
    _add_diagnostics_arguments(p.add_argument_group("Diagnostics"))
    return p


def _apply_profile(
    args: argparse.Namespace,
    parser: argparse.ArgumentParser,
    overrides: dict[str, object],
) -> None:
    """Fill each override whose dest the user left at the parser default.

    ponytail: a user who explicitly passes the default value (e.g. the value
    --probe-calls already defaults to) looks unset and the profile wins. Harmless
    — the result is the value they asked for — and avoids per-flag sentinels.
    """
    for dest, value in overrides.items():
        if getattr(args, dest) == parser.get_default(dest):
            setattr(args, dest, value)


def parse_args(args: list[str] | None = None) -> argparse.Namespace:
    parser = build_parser()
    ns = parser.parse_args(args)
    if ns.scan_profile:
        _apply_profile(ns, parser, SCAN_PROFILES[ns.scan_profile])
    return ns


def _load_urls_from_file(path: Path) -> list[str]:
    """Load URLs from file, one per line, skip comments and blanks."""
    if not path.is_file():
        return []
    urls = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            urls.append(line)
    return urls


def build_url_list(args: argparse.Namespace) -> list[str]:
    urls: list[str] = []

    if args.targets:
        urls.extend(args.targets)

    if args.targets_file:
        p = Path(args.targets_file)
        if not p.is_file():
            print(f"Error: targets file not found: {p}", file=sys.stderr)
            sys.exit(1)
        urls.extend(_load_urls_from_file(p))

    if args.public_targets and PUBLIC_TARGETS_FILE.is_file():
        urls.extend(_load_urls_from_file(PUBLIC_TARGETS_FILE))

    if args.port_range:
        try:
            urls.extend(expand_port_range(args.port_range))
        except ValueError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)

    if not urls:
        print(
            "Error: specify --targets, --port-range, --targets-file, or --public-targets",
            file=sys.stderr,
        )
        sys.exit(1)

    seen: set[str] = set()
    deduped: list[str] = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            deduped.append(u)
    return deduped
