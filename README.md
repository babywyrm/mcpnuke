# mcpnuke

[![CI](https://github.com/babywyrm/mcpnuke/actions/workflows/tests.yml/badge.svg)](https://github.com/babywyrm/mcpnuke/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/mcpnuke)](https://pypi.org/project/mcpnuke/)
[![Python](https://img.shields.io/pypi/pyversions/mcpnuke)](https://pypi.org/project/mcpnuke/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**MCP Red Teaming & Security Scanner**

Security scanner for [Model Context Protocol](https://modelcontextprotocol.io)
servers. Combines **static metadata analysis** with **active behavioral
probing** — connects to MCP servers, enumerates tools/resources/prompts,
calls tools with safe payloads, and maps every finding onto the **OWASP
Agentic Top 10 (2026)**, **OWASP MCP Top 10 (2025)**, **OWASP LLM Top 10
(2026/2025)**, and **five identity lanes** so newcomers can learn the threat
vectors and experts can audit exact check coverage.

Works against standard MCP (SSE, Streamable HTTP), **local stdio servers**
(`npx`, `python`, etc.), non-standard tool servers (`POST /execute`), and
Kubernetes-internal MCP deployments.

Use with [DVMCP](https://github.com/harishsg993010/damn-vulnerable-MCP-server)
for training, or point at any MCP server in dev/staging/prod.

**See [CHANGELOG.md](CHANGELOG.md) for recent changes and planned work.**

---

## Contents

**On this page**

- [Install](#install)
  - [To use mcpnuke](#to-use-mcpnuke)
  - [To work on mcpnuke](#to-work-on-mcpnuke)
- [Quick Start](#quick-start)
- [How It Works](#how-it-works)
- [Security Checks](#security-checks)
- [OWASP Alignment & Identity Lanes](#owasp-alignment--identity-lanes)
- [CLI Reference](#cli-reference)
- [Kubernetes Deployment](#kubernetes-deployment)
- [Exit Code](#exit-code)
- [Authorized Use](#authorized-use)
- [Contributing](#contributing)
- [License](#license)

**Reference**

| Document | Contents |
|----------|----------|
| [docs/owasp-alignment.md](docs/owasp-alignment.md) | OWASP Agentic (2026), MCP (2025), and LLM (2026/2025) primer & check map |
| [docs/lanes.md](docs/lanes.md) | Identity lanes (1–5), transports (A–E), per-lane threat coverage |
| [docs/cli-reference.md](docs/cli-reference.md) | Every flag, generated from the parser |
| [docs/checks.md](docs/checks.md) | Full check inventory with severities |
| [docs/scan-modes.md](docs/scan-modes.md) | Scan modes and fast-mode scoring |
| [docs/ai-analysis.md](docs/ai-analysis.md) | Claude, Bedrock, Ollama, OpenAI-compat, and OpenCode CLI analysis |
| [docs/kubernetes.md](docs/kubernetes.md) | In-cluster deployment and posture checks |
| [docs/methodology.md](docs/methodology.md) | Probing methodology, risk scoring, attack chains |
| [docs/spec-surface.md](docs/spec-surface.md) | MCP 2026-08-22 roadmap: what we speak, scan, and can probe next |
| [QUICKSTART.md](QUICKSTART.md) | Recipes by goal, then the lab notes |
| [docs/ci-cd-guide.md](docs/ci-cd-guide.md) | Integrating scans into your pipeline |
| [walkthrough/owasp-demo.md](walkthrough/owasp-demo.md) | Zero-Docker live OWASP 10/10 & 5-lane demo walkthrough |
| [walkthrough/README.md](walkthrough/README.md) | Guided DVMCP scan, finding by finding |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Setup, check-authoring recipe, test invariants |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting and authorized-use guidance |

**Ecosystem**

[agentic-sec](https://github.com/babywyrm/agentic-sec) — architecture,
walkthroughs and cross-project guides for camazotz + nullfield + mcpnuke.

**mcpnuke and [stoneburner](https://github.com/babywyrm/stoneburner) meet at
the agent.** mcpnuke scans the MCP server — whether the tools will do the
dangerous thing. stoneburner grades the model — whether the model will ask
them to. An attack chain needs both halves, so the tools complement rather
than overlap: mcpnuke's `--chain-replay` proves the server half, stoneburner's
`adversarial` / `toolcall` suites measure the model half. Neither scans the
other's layer.

---

## Install

### To use mcpnuke

**One-liner:**
```bash
curl -LsSf https://raw.githubusercontent.com/babywyrm/mcpnuke/main/install.sh | bash
```

Picks `uv tool`, `pipx` or `pip --user`, whichever you have. All three install
mcpnuke into its own environment, so its dependency pins cannot disturb the
rest of your Python. Pass `--extras all` for the optional features, or
`--dry-run` to see the plan first.

**Or install it yourself:**
```bash
uv tool install mcpnuke          # recommended
pipx install mcpnuke
pip install --user mcpnuke
```

**Verify:**
```bash
mcpnuke --doctor
```

Optional extras: `ai` (Claude analysis), `server` (the `mcpnuke-runner` HTTP
job API), `all` (everything). The scanner itself, Kubernetes checks
included, needs none of them — `uv tool install 'mcpnuke[all]'` if you want the lot.

### To work on mcpnuke

```bash
git clone https://github.com/babywyrm/mcpnuke.git && cd mcpnuke
./quickstart.sh
```

Creates a `.venv`, installs every extra including `dev`, runs the test suite
and prints usage. After that `./scan` and `uv run mcpnuke` both work with no
activation, because `uv run` finds the project venv on its own.

Manual equivalents:
```bash
uv sync --all-extras                              # uv
python3 -m venv .venv && source .venv/bin/activate && pip install -e ".[all,dev]"
```

---

## Quick Start

**New to mcpnuke?** Run **`./walkthrough/owasp_demo.sh`** (zero Docker, under
30s) with the **[Live OWASP 10/10 Walkthrough](walkthrough/owasp-demo.md)** to
see every OWASP Agentic, MCP, LLM, and identity-lane vector fire against the
built-in Acme Corp demo server, or try the Docker-based **[DVMCP Walkthrough](walkthrough/README.md)**.

```bash
# Single target
./scan --targets http://localhost:2266

# DVMCP challenges 1–10
./scan --port-range localhost:9001-9010 --verbose

# Authenticated endpoint (JWT, PAT, etc.)
./scan --targets https://api.githubcopilot.com/mcp/ --auth-token-file ./token

# OIDC auto-token (Keycloak, etc.)
./scan --targets http://localhost:9090/mcp \
  --oidc-url http://keycloak:8080/realms/myapp \
  --client-id myapp --client-secret SECRET \
  --oidc-resource http://localhost:9090/mcp

# JSON report for CI (includes proof-ranked priority_actions + impact/fix/verify,
# OWASP Agentic/MCP/LLM alignment, and an AIBOM-style inventory per target)
./scan --port-range localhost:9001-9010 --json report.json

# OWASP Agentic (2026) + OWASP MCP (2025) + Identity Lane views in the terminal
./scan --targets http://localhost:9001 --no-invoke --owasp-agentic --owasp --by-lane

# Suggest a NullfieldPolicy from findings (proved chains → DENY sink + HOLD sources)
./scan --targets http://localhost:8080/mcp --generate-policy fix.yaml

# Differential scan (compare to baseline)
./scan --targets http://localhost:9001 --baseline baseline.json

# Scan a local MCP server via stdin/stdout (no proxy needed)
./scan --stdio 'npx -y @modelcontextprotocol/server-everything'

# Fast scan (~2min vs ~30min) — static checks read the full catalog; probes sample the top 5
./scan --targets http://localhost:9090 --fast --verbose

# AI-powered analysis (Claude, AWS Bedrock, Ollama, OpenAI-compat, or OpenCode CLI)
./scan --targets http://localhost:9002/sse --claude --verbose
./scan --targets http://localhost:9002/sse --ollama-analysis http://<ollama-host>:11434
./scan --targets http://localhost:9002/sse --openai-url https://openrouter.ai/api/v1 --openai-model openai/gpt-5 --openai-api-key-file ~/.secrets/openrouter.key
./scan --targets http://localhost:9002/sse --opencode --opencode-model openrouter/openai/gpt-5

# Run tests
uv run pytest tests/ -v
```

All `./scan` commands also work as `uv run mcpnuke` (no activation needed),
`mcpnuke` (with venv activated), or `.venv/bin/mcpnuke`.

More recipes — DPoP + token introspection + JWKS hardening, grouped findings,
parallel probes, Ollama ensembles, K8s discovery, per-lane reporting,
production safety passes — in **[QUICKSTART.md](QUICKSTART.md)**.

**Exit codes:** `0` clean at the `--fail-on` threshold, `1` findings at or
above it, `2` scan error. Full table under [Exit Code](#exit-code).

**SARIF output:** Use `--sarif results.sarif` to emit a SARIF 2.1.0 report
for GitHub Code Scanning, VS Code, and IDE integration. Findings map as:
CRITICAL/HIGH — `error`, MEDIUM — `warning`, LOW — `note`. Each result
carries the same impact, fix, and verify text as the console priority
action, and the rule help repeats it.

See [CI/CD Integration Guide](docs/ci-cd-guide.md) for GitHub Actions, GitLab CI,
and mcpnuke-runner setup.

---

## How It Works

```
1. CONNECT        Detect transport (SSE, Streamable HTTP, stdio, or custom tool server)
2. ENUMERATE      initialize → tools/list → resources/list → prompts/list
                  (or probe tool names for non-MCP /execute APIs)
3. STATIC CHECKS  Pattern-match metadata (names, descriptions, schemas)
4. PROBE          Call tools with safe payloads, read resources
5. ANALYZE        Scan responses for injection, exfil, leakage, drift
6. AGGREGATE      Detect attack chains across findings
7. REPORT         Priority actions (fix first) + console/JSON (+ optional policy)
```

### Scan Phases

The scanner runs checks in a deliberate order:

| Phase | What Happens |
|-------|-------------|
| **Static** | Pattern-match on tool names, descriptions, schemas. No server interaction beyond enumeration. |
| **Behavioral** | Light interaction: re-list tools, read resources, send invalid methods. |
| **Deep Probes** | Active tool invocation with safe payloads. Analyze responses for threats. |
| **Transport** | CORS, unauthenticated SSE, cross-origin POST. |
| **Aggregate** | Cross-reference all prior findings to detect compound threats. |
| **AI** (optional) | Claude, Ollama, any OpenAI-compatible `/chat/completions` endpoint, or sandboxed OpenCode CLI reads definitions, tool output, and findings, and can replay proposed chains. Requires `--claude`, `--ollama-analysis`, `--openai-url`, or `--opencode`. |

Which checks run in each phase, and under what conditions, is in
**[docs/checks.md](docs/checks.md)**.

How the probes are built, how findings are scored and chained, and how to test
all of it against DVMCP, is in **[docs/methodology.md](docs/methodology.md)**.

---

## Security Checks

mcpnuke runs 120 checks across static, behavioral, infrastructure and aggregate
phases, covering 57 of 57 threat IDs (100%) in the agentic-sec threat taxonomy.
See **[docs/checks.md](docs/checks.md)** for the full inventory with severities
and detection notes.

---

## OWASP Alignment & Identity Lanes

MCP and agentic attack vectors are still new to many teams, so mcpnuke maps
every finding onto three OWASP standards plus five identity lanes — giving
newcomers a plain-language primer and experts an exact check-to-standard audit
trail:

| Standard / Dimension | Coverage | Flag | Deep-dive guide |
|----------------------|----------|------|-----------------|
| **OWASP Top 10 for Agentic Applications (2026)** | **10 / 10** (`ASI01`–`ASI10` server surfaces; model alignment → `stoneburner`) | `--owasp-agentic` | [docs/owasp-alignment.md](docs/owasp-alignment.md#owasp-top-10-for-agentic-applications-2026) |
| **OWASP MCP Top 10 (2025)** | **10 / 10** (`MCP01`–`MCP10`, verified against `tests/owasp_lab`) | `--owasp` | [docs/owasp-alignment.md](docs/owasp-alignment.md#owasp-mcp-top-10-2025) |
| **OWASP Top 10 for LLM Applications (2026 / 2025)** | **10 / 10** (`LLM01`–`LLM10` server surfaces; model weights → `stoneburner`) | `--owasp-llm` | [docs/owasp-alignment.md](docs/owasp-alignment.md#owasp-top-10-for-llm-applications-2026-default--2025-edition) |
| **Identity Lanes (1–5) & Transports (A–E)** | **57 / 57** `MCP-T` IDs across `human-direct`, `delegated`, `machine`, `chain`, `anonymous` | `--by-lane` | [docs/lanes.md](docs/lanes.md) |

Pass `--owasp-llm-edition 2025` to keep the 2025 LLM numbering. `--json`
always writes `owasp_agentic`, `owasp_mcp`, and `owasp_llm` blocks alongside
findings. `--coverage-report` intersects findings with a live camazotz lane
corpus. `tests/owasp_lab` carries one planted marker per server-observable
category (including `MCP08` `audit_evasion` and `ASI09`
`tool_annotation_deception`); `tests/reference_target` stays quiet.

---

## CLI Reference

Every flag, its argument group, and the environment variable that backs it:
**[docs/cli-reference.md](docs/cli-reference.md)**, generated from the parser
so it cannot drift.

- Scan modes (`--fast`, `--safe-mode`, `--no-invoke`) and how `--fast` picks
  which tools to sample: **[docs/scan-modes.md](docs/scan-modes.md)**
- `--claude`, `--bedrock`, `--ollama-analysis`, `--openai-url`, and `--opencode`,
  and what the AI layer adds over the deterministic checks: **[docs/ai-analysis.md](docs/ai-analysis.md)**

---

## Kubernetes Deployment

mcpnuke also deploys as a K8s Job to scan cluster-internal MCP services and
audit the Kubernetes posture from inside. Manifests, RBAC, the in-cluster check
list and CronJob scheduling: **[docs/kubernetes.md](docs/kubernetes.md)**.

---

## Exit Code

The exit code reports the `--fail-on` threshold, not the raw finding count.
A scan that reports only LOW findings exits `0` under the default threshold.

| Code | Meaning |
|------|---------|
| **0** | Clean — nothing at or above the `--fail-on` threshold (default: `high`) |
| **1** | Findings — at least one finding at or above that threshold |
| **2** | Error — scan did not complete successfully (e.g. unreachable target, bad flags, a check that crashed, a server that rate-limited enumeration) |

`--fail-on any` exits `1` on any finding at all; `--fail-on none` always exits
`0`, for informational scans.

A check that crashes does not stop the others. The scan finishes, the report
says "Incomplete scan" and names the check, `--json` carries it under the
target's `check_errors`, and the exit is `2` even when findings meet the
threshold.

---

## Authorized Use

mcpnuke actively probes targets. By default it calls tools and sends
injection and SSRF payloads, which on a real server can create data or
trigger outbound requests. Multi-step chain replay (`--chain-replay`) is
off unless you ask for it.

**Only scan systems you own or have written authorization to test.**

Against anything you do not control, start with `--no-invoke` (static-only, never
calls a tool), then `--safe-mode` (skips tools classified dangerous) once you
know the blast radius. Full guidance, plus how to handle the sensitive output a
scan produces, is in **[SECURITY.md](SECURITY.md)**.

---

## Contributing

Bug reports about **detection quality — false positives and false negatives —
are the most valuable contribution**, because operator trust in the output is
what makes the tool worth running.

Setup, the check-authoring recipe, severity calibration, and the invariants the
test suite guards: **[CONTRIBUTING.md](CONTRIBUTING.md)**. Working with an AI
coding agent (Codex, Cursor, etc.)? It should read **[AGENTS.md](AGENTS.md)**
first.

To report a vulnerability *in mcpnuke itself*, use private reporting as described
in [SECURITY.md](SECURITY.md) rather than a public issue.

---

## License

[MIT](LICENSE) © babywyrm
