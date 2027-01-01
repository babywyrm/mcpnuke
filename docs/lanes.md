# Identity Lanes & Transports

mcpnuke labels every lane-scoped finding with two ecosystem-shared dimensions
sourced from the agentic-identity Identity Flow Framework and frozen by
[ADR 0001 — Five-Transport Taxonomy](https://github.com/babywyrm/camazotz/blob/main/docs/adr/0001-five-transport-taxonomy.md).

## Identity lanes

The *who* — request initiator. Every MCP tool call crosses a trust boundary
under some identity. Treating all calls the same hides the real blast radius:
a missing check in **Lane 5 (`anonymous`)** is exploitable from the internet
without credentials, while the same bug in **Lane 4 (`chain`)** lets one
compromised agent pivot laterally into downstream tools.

| Lane | Slug | Description | Default policy posture (`nullfield`) |
|------|------|-------------|--------------------------------------|
| 1 | `human-direct` | Human authenticates directly — browser, CLI, or desktop app with a personal token. | `ALLOW` |
| 2 | `delegated` | Human → agent token exchange (OAuth on-behalf-of) acting with scoped authority. | `HOLD` |
| 3 | `machine` | Autonomous workload identity (SPIFFE, Kubernetes ServiceAccount tokens, bot certs). | `SCOPE` |
| 4 | `chain` | Agent → agent / chained multi-hop delegation across tools or servers. | `DENY` |
| 5 | `anonymous` | Pre-auth or unauthenticated surface — no verified caller identity at all. | `ALLOW+budget` |

### Per-lane threat & OWASP coverage

`mcpnuke/data/taxonomy/lanes.yaml` indexes **57 threat IDs** (`MCP-T01` through
`MCP-T58`) across the five lanes. For plain-language definitions of every OWASP
category referenced below, see **[docs/owasp-alignment.md](owasp-alignment.md)**.

| Lane | Slug | Threat IDs | Transports | What goes wrong here | Primary OWASP Agentic / MCP buckets |
|------|------|------------|------------|----------------------|-------------------------------------|
| **1** | `human-direct` | **8** (`MCP-T04`, `T07`, `T11`, `T16`, `T17`, `T20`, `T33`, `T57`) | A, B, C | Confused deputy token replay, missing tool-layer RBAC, credentials leaked into a human session, cross-session context leaks. | `ASI01`, `ASI03`, `ASI06` · `MCP01`, `MCP06`, `MCP07`, `MCP10` |
| **2** | `delegated` | **20** (`MCP-T01`, `T02`, `T06`, `T12`, `T13`, `T21`, `T23`, `T24`, `T26`, `T29`–`T31`, `T35`, `T36`, `T38`, `T41`, `T42`, `T44`, `T46`, `T56`) | A, B, C, D, E | Prompt injection hijacking delegated intent, SSRF via tool, command injection, token scope creep, audit suppression, exfiltration chains. | `ASI01`, `ASI02`, `ASI03`, `ASI04`, `ASI05` · `MCP01`–`MCP08` |
| **3** | `machine` | **12** (`MCP-T08`, `T09`, `T18`, `T19`, `T28`, `T34`, `T37`, `T43`, `T53`–`T55`, `T58`) | A, B, C, D | Over-privileged service accounts or bot certs, supply-chain tampering, unauthenticated inference backends, hardcoded workload secrets. | `ASI03`, `ASI04`, `ASI05` · `MCP01`, `MCP02`, `MCP03`, `MCP04`, `MCP05`, `MCP07` |
| **4** | `chain` | **11** (`MCP-T05`, `T10`, `T22`, `T25`, `T27`, `T32`, `T39`, `T45`, `T47`–`T49`) | A, B, C, D, E | Agent-to-agent credential forwarding, multi-hop delegation abuse, cascading loops, cross-agent memory poisoning, cost exhaustion. | `ASI01`, `ASI02`, `ASI03`, `ASI06`, `ASI07`, `ASI08` · `MCP01`, `MCP02`, `MCP06`, `MCP07`, `MCP10` |
| **5** | `anonymous` | **6** (`MCP-T03`, `T14`, `T15`, `T50`, `T51`, `T52`) | A | Pre-auth tool poisoning and rug pulls, unauthenticated tool invocation, anonymous rate-limit exhaustion, leaked credentials before login. | `ASI01`, `ASI02`, `ASI03`, `ASI04` · `MCP01`, `MCP03`, `MCP06`, `MCP07` |

## Transports

The *how* — wire / process surface, codes A through E per ADR 0001:

| Code | Name | Notes |
|------|------|-------|
| A | MCP JSON-RPC | The protocol most of this scanner exercises directly |
| B | Direct wire API | REST / gRPC / GraphQL the agent calls outside MCP |
| C | In-process SDK / library | Python imports, in-process function calls |
| D | Subprocess / native binary | Agent spawns `kubectl`, `terraform`, etc.; credentials cross the fork boundary |
| E | Native LLM function-calling | OpenAI tools, Anthropic `tool_use`, Gemini function-calling — no MCP wire involved |

## How findings carry them

The Finding dataclass carries `lane: int | None` and `transport: str | None`.
When a finding has a `taxonomy_id`, both are resolved automatically from the
taxonomy (`mcpnuke/data/taxonomy/lanes.yaml`); checks can also set them
explicitly via the `lane_tagged()` helpers in `mcpnuke/checks/_lane_helpers.py`.

- `--by-lane` groups findings by lane with per-lane severity tallies.
- `--coverage-report` intersects findings with camazotz's schema-v1 lane
  corpus.
- Findings that are not lane-scoped (rate limit, TLS hygiene, generic HTTP
  surface) keep `lane=None` and report under "Uncategorized."

Worked examples of both reports: [QUICKSTART.md](../QUICKSTART.md), section 12
(Per-Lane Reporting and Coverage).

> Transports D and E currently appear in the taxonomy and `--by-lane`
> output for camazotz-side coverage tracking; in mcpnuke's own check
> emissions, lane-tagged findings are predominantly Transport A (MCP
> JSON-RPC) since that is the wire mcpnuke speaks. D / E coverage shows
> up via `--coverage-report` against a camazotz target that exercises
> those surfaces.
