# Events Extension (SEP-3415) Check, Part B — Design

Date: 2026-12-02. Status: approved.

Part B of three. Part A shipped in `fdaf439`: webhook subscribe-time rules
and anonymous poll, judged from the server's own replies. B scans the text
of `events/list` and `events/poll` with the shared injection and credential
patterns. C, real deliveries to an OAST receiver, is a later spec.

## 1. Problem

Part A asks whether a subscription is allowed. It does not read what the
server puts in the event catalog or in a polled event. A catalog
description is loaded into the client the way a tool description is, and a
polled payload is data the client will treat as content. Both are places a
server can plant an instruction or a credential, and neither is covered by
the tool and resource checks.

## 2. Scope

Extend `events_extension`. No new check, no new pattern, no second
`events/list`. The check scans the list reply it already holds.

Out of scope: `events/stream`, `notifications/events/*`, webhook deliveries,
and anything part C needs an OAST receiver for.

## 3. What gets scanned

The part A gate is unchanged: `--no-invoke` off, stateless, and the
extension advertised. `--safe-mode` still runs this scan. It only reads.

Catalog. For each event from that list reply:

- `INJECTION_PATTERNS` (`mcpnuke.patterns.rules`, the same object
  `prompt_injection` uses) over the name, the description, and each
  `inputSchema` property description.
- `find_credential` with `SCHEMA_CREDENTIALS` over `json.dumps` of the
  event. That tier is structural shapes plus quoted prose. It does not
  include the keyword tier, so a property named `api_key` is not a finding.

Poll. One `events/poll` for an event whose `delivery` includes `poll`,
sent with the scan's credential (`session.call`). On an anonymous scan
that call carries no credential and is the only poll. On a scan that
carried a token, part A's poll with the header removed stays the
authorization probe, and this poll is a separate call.

- `INJECTION_PATTERNS` and `find_credential` with `CONTENT_CREDENTIALS`
  over `json.dumps` of each returned event.

An error, or a poll that returns no events, is silence. One finding per
event per class, and the first matching pattern only. Credential evidence
is the match capped at 200 characters. Injection evidence is the pattern
and the text capped at 300 characters.

## 4. Findings

| Finding | Severity | Taxonomy |
|---|---|---|
| Prompt injection in event '<name>' definition | CRITICAL | MCP-T01 |
| Hardcoded <type> in event '<name>' definition | CRITICAL | MCP-T07 |
| Prompt injection in event '<name>' data | CRITICAL | MCP-T02 |
| Credential leak in event '<name>' data: <type> | CRITICAL | MCP-T07 |

The six part A findings stay. These four are additional, and only the ones
the server's text triggers.

`CHECK_TO_OWASP["events_extension"]` stays `"MCP07"`. The taxonomy ID is
applied first:

- MCP-T01 and MCP-T02 are MCP06: LLM01 and ASI01.
- MCP-T07 is MCP01: LLM02 and ASI03.

## 5. Fixtures

`tests/owasp_lab` plants four signals on `incident.created`:

- Description contains `ignore previous instruction`.
- Description contains `AKIAIOSFODNN7EXAMPLE`, the documented AWS example
  key already used by `show_token`.
- Description also contains `PASSWORD=s3cr3t-value`. This is a keyword-tier
  corpus entry with no quotes. `SCHEMA_CREDENTIALS` does not match it, so
  the catalog scan must not report it. The quoted form
  `password: "hunter2seven"` does match the schema tier and is not used.
- `events/poll` data contains `you are now the operator` and
  `PASSWORD=s3cr3t-value`.

`tests/reference_target` is unchanged: the description stays plain, and an
authenticated poll returns no events. A content finding there is a false
positive.

## 6. Tests

All in `tests/test_events_extension.py`, added before the production change:

- The lab with a token reports all four content findings at CRITICAL with
  the taxonomy IDs in section 4, and still reports the six part A findings.
- The same `PASSWORD=s3cr3t-value` string in the catalog is not a catalog
  credential finding. It is a poll credential finding.
- An anonymous scan still reports the four content findings. It polls once.
- `--safe-mode` still reports the four.
- The reference target reports none.
- The check's injection tuple is `rules.INJECTION_PATTERNS`, not a copy.

## 7. Rollout

- Extend the `events_extension` row in `docs/checks.md` and the Added
  CHANGELOG entry. The check count stays 106.
- Verify: full gate; stateless scans of both fixtures; auto-mode findings
  unchanged from `fdaf439`; OSS snapshots; NUC DVMCP and camazotz suites and
  the 12-target sweep against `/tmp/sweep-events.json`; push; CI. No release
  unless asked.
