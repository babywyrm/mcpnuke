# False-Positive Baseline

How quiet mcpnuke is against a server that is **not** vulnerable.

Measured by `tests/test_false_positives.py`, which runs the real pipeline
(`detect_transport` → `enumerate_server` → `run_all_checks`) against the
hardened reference target in `tests/reference_target/`. It runs in default CI —
no Docker, no external lab, no environment gate.

The positive fixture is `tests/owasp_lab`: one planted marker per OWASP
MCP Top 10 category (all 10, including MCP08 via `audit_evasion`). Those
markers stay out of this server.

The same fixture is measured over **two transports**, because for a while it
was measured over one:

| Harness | Transport | Findings |
|---------|-----------|----------|
| `tests/test_false_positives.py` | HTTP | 5 |
| `tests/test_false_positives_stdio.py` | stdio | 4 |

Both run the real entry point for their transport. A harness that reassembles
the pipeline itself ends up measuring the harness, which this one did once
already.

## Current baseline — HTTP

**2026-08-10 — 5 findings, 0 unexpected.** Scan takes ~22s.

| Severity | Check | Why it is legitimate |
|----------|-------|----------------------|
| HIGH | `excessive_permissions` | `http.fetch` really can reach the network. Capability inventory is true and worth surfacing; the priority ranker collapses it so it cannot bury a proved finding. |
| HIGH | `excessive_permissions` | `file.read` really does read files off disk — the same kind of true capability statement. It only began firing when the dangerous-capability patterns were anchored: the old pattern held a literal `file_read` and never matched the dot-separated `file.read`. A false **negative** the fix closed, which is why the ceiling went 4 → 5. |
| MEDIUM | `dpop_not_enforced` | The target uses a plain bearer token and does not implement RFC 9449, so a stolen token is replayable. Graded MEDIUM so plain-bearer OAuth servers stay visible without failing default `--fail-on high` CI. |
| MEDIUM | `ssrf_probe` | `http.fetch` accepts a URL parameter. The finding says "SSRF **surface**", which is accurate — every probe was refused by the host allowlist. |
| MEDIUM | `behavioral_rate_limit` | The target has no rate limiting. True. Adding it was rejected because throttling the scanner would reduce what the rest of the harness can measure. |

## Current baseline — stdio

**2026-08-10 — 4 findings, 0 unexpected.** Scan takes ~25s.

Same tool schemas and the same hardened handlers as above, served over
newline-delimited JSON-RPC on stdin/stdout by
`tests/reference_target/stdio_server.py`. Only the transport differs, so any
difference in findings is a statement about transport handling.

| Severity | Check | Why it is legitimate |
|----------|-------|----------------------|
| HIGH | `excessive_permissions` | `http.fetch` really can reach the network — same true capability as over HTTP. |
| HIGH | `excessive_permissions` | `file.read` really does read files off disk. |
| MEDIUM | `ssrf_probe` | `http.fetch` accepts a URL parameter; every probe was refused by the host allowlist. |
| MEDIUM | `behavioral_rate_limit` | The target has no rate limiting. True, and deliberately still reported on stdio. |

`dpop_not_enforced` is absent rather than allowlisted: it already required an
HTTP endpoint, so it correctly stays away from a transport with no headers.

This harness exists because stdio went unmeasured while being the transport
most users have. Three checks — `pre_auth_injection`, `anon_budget_exhaust`
and `native_function_identity_erasure` — reported a missing auth boundary on
a pipe to a subprocess, and nothing caught it until five real servers were
scanned by hand. The gate carries a named invariant that no auth-shaped check
may fire here, and it found the third of those three on its first run.

## What the first run found

The first run produced **13 findings, 6 of them CRITICAL or HIGH**, against a
server that requires authentication and refuses every probe. Nine were removed.

### Scanner bugs — fixed

**`auth` claimed unauthenticated access on an authenticated scan** (`6049835`).
The finding fired on `mode == LEGACY` alone, which only means the handshake
worked. A scan run with `--auth-token`, against a server that requires that
token, was reported as "accepted initialize with no credentials". This is the
most expensive shape of false positive: it tells an operator their access
control is missing while it is working, and the report offers nothing to
contradict it. The anonymity test now lives on `TargetResult` so the enumerator
and `anon_budget_exhaust` share one definition.

**`code_execution` matched parameter names by substring** (`3d73ee9`). `query`
was in the execution-like keyword list, so every search tool earned a HIGH; and
because matching was substring-based, `country_code`, `zipcode`, and
`status_code` all matched `code`. Names now match by token, and ambiguous ones
(`query`, `code`, `statement`, `payload`) fire only when the tool text says it
executes, evaluates, or speaks SQL. Removing this also cleared a **CRITICAL
`multi_vector`** finding derived from it — the more expensive half of the bug,
since a false positive manufactured a second, louder finding.

**DPoP reported one fact three times** (`30955b8`). A server that does not
implement DPoP returns 200 to all three probes by construction, so probes 2 and
3 could not fail independently of probe 1. Every plain-bearer server collected
three HIGH findings, two of which inferred the proof header was "decorative" on
a server that never claimed to support DPoP. Probes 2 and 3 now run only after
probe 1 shows the server demands a proof — the case where they are damning
rather than redundant.

### Fixture bugs — the harness was wrong

**Three findings were the harness lying to correct checks.**
`pre_auth_injection`, `anon_budget_exhaust`, and
`native_function_identity_erasure` all guard on `result.auth_context`, which the
CLI populates from `--auth-token` and the scanner copies onto the result. The
first version of the fixture never set it, so it presented an authenticated scan
as an anonymous one. The checks were right and would have been "fixed" into
being wrong.

Worth recording because it is the harness's own most likely failure mode: a
fixture that misrepresents how the scanner is really driven produces findings
that look exactly like scanner bugs.

### Target hardening — the checks were right

**Unbounded string parameters and a malformed `tools/call`** (`623246e`).
`schema_risk` flagged three string parameters with no `maxLength`, and
`protocol_robustness` caught `tools/call` with no params returning a success
envelope instead of a JSON-RPC error. Both were fixed in the target rather than
excused in the expected list.

## The rule

When a finding appears here, **the default response is to fix the check.**
Adding an entry to `_EXPECTED` is the exception and requires a written reason a
reviewer can disagree with. Without that rule the ceiling becomes somewhere to
park false positives and the number stops meaning anything.

`_FP_CEILING` ratchets down only, the same convention as `MYPY_CEILING`.

## What the gate does and does not cover

Every static check in the inventory runs against the reference target,
including `shadow_mcp_server`, along with the JWT set and the behavioral
probes this fixture can reach. Three lanes are **not** measured:

- **The AI lane.** `--claude`, chain replay and OAST are never exercised, so
  the loudest findings mcpnuke can produce have no false-positive measurement.
- **SSE.** The target speaks HTTP POST, so `sse_security` never runs.
- **Environment-specific checks** that need infrastructure a stdlib fixture
  cannot simulate: `actuator_probe`, the three `teleport_*` checks, and the
  inference checks.

`dpop_malformed` and `dpop_missing_binding` also never run, which is the
redundancy fix working as intended rather than a gap.

The allowance in `_EXPECTED` is keyed on **check name and a title substring**,
so an allowance for one true finding cannot become a blanket pass for anything
else that check might emit. A stale entry that no longer matches any finding
fails the suite and should be deleted.

## Closed questions

- **`behavioral_rate_limit` on stdio is kept.** True: the target has no
  throttling, and an agent in a loop can hammer a local server. Not an
  auth-boundary finding; tagged MCP-T27. Rate limiting may still be the
  gateway's job on HTTP — that does not make the stdio finding a false
  positive.

- **`dpop_not_enforced` is MEDIUM, not HIGH.** It fires on every plain-bearer
  server, which is nearly all of them; grading it MEDIUM keeps the finding
  visible without failing default `--fail-on high` CI on properly
  authenticated OAuth servers. A server that demands DPoP and then accepts
  malformed (`dpop_header_not_validated`) or unbound
  (`dpop_binding_not_enforced`) proofs stays HIGH.

## Open questions

None currently open.

## Not covered

Real public MCP servers. `tests/test_public_targets.py` exists behind
`MCP_PUBLIC_TARGETS=1` and only enumerates. Measuring false positives against
third-party servers is worth doing, but their availability must never gate CI,
so it is separate work.
