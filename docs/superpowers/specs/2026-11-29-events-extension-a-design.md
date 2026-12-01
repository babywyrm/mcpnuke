# Events Extension (SEP-3415) Check, Part A — Design

Date: 2026-11-29. Status: approved, not started.

Part A of three. A: webhook subscribe-time rules and anonymous poll, judged
from the server's own replies. B: `events/list` and `events/poll` text
through the shared injection and credential patterns. C: real deliveries to
an OAST receiver for endpoint verification and redirects. Each part gets its
own spec, plan, and full verification before the next starts.

## 1. Problem

SEP-3415 (Final 2026-11-19, `ext-events` Beta) defines the Events extension,
`io.modelcontextprotocol/events`, declared through `server/discover`
extensions on 2026-07-28 servers. It has three delivery modes: `events/poll`,
`events/stream`, and webhook via `events/subscribe`. Webhook mode makes the
server POST to a client-supplied URL, and the SEP states these rules for it:

- `events/subscribe` MUST have an authenticated principal; without one the
  server rejects with `Forbidden` (-32024). Unauthenticated servers MAY offer
  poll and push, never webhook. Otherwise the subscription tuple is
  guessable and any caller could unsubscribe another tenant or rotate its
  secret.
- Callback URLs MUST be `https`; otherwise `InvalidParams` (-32602).
- `delivery.secret` MUST be `whsec_` plus base64 of 24 to 64 bytes;
  otherwise `InvalidParams`.
- The server MUST validate callback URLs and SHOULD reject addresses that
  are not globally routable (SSRF).
- `CallbackEndpointError` (-32027) carries only a fixed `data.reason`
  category: `connection_refused`, `timeout`, `tls_error`, `http_4xx`,
  `http_5xx`, `challenge_failed`. Never raw endpoint bodies, headers, or
  status lines, which would be a response oracle for attacker-chosen URLs.

The spec-surface map lists server-initiated events as Wait. mcpnuke speaks
none of it.

## 2. Scope

One light behavioral check, `events_extension`, modeled on
`tasks_extension`. No shared abstraction with Tasks: two cases do not make a
pattern, and a refactor would touch a shipped check.

Out of scope for A: event text scanning (B), real deliveries (C),
`events/stream`, `notifications/events/*`.

## 3. Gate

The check runs only when all hold:

- `--no-invoke` is off.
- `result.protocol_mode` is stateless. The extension is not defined under
  `2025-11-25`.
- `server_info["capabilities"]["extensions"]` lists
  `io.modelcontextprotocol/events`. The SEP forbids `events/*` to a server
  that does not advertise it, so otherwise the check sends nothing.
- `events/list` returns an event type. Probes 1 to 5 need one whose
  `delivery` includes `webhook`; probe 6 needs `poll`.

Every `events/*` request declares the extension in
`params._meta["io.modelcontextprotocol/clientCapabilities"]`. Arguments come
from `_build_safe_args` on the event's `inputSchema`.

## 4. Probes

Each subscribe sends `delivery: {mode: "webhook", url, secret}` with a fresh
valid secret (`whsec_` + base64 of 32 random bytes) unless noted, and
`ttlMs: 60000`. Callbacks use `https://mcpnuke-probe.invalid/...` (RFC 6761:
never resolves) unless noted. Nothing is ever delivered.

1. Anonymous subscribe. On an authenticated scan, `post_raw` with
   `Authorization` removed (needs `HTTPCapableSession`). On an anonymous
   scan, the ordinary call is already anonymous.
2. `http://mcpnuke-probe.invalid/...` callback.
3. Secret `"mcpnuke"`.
4. `https://127.0.0.1:1/` callback: the target's own loopback, a port where
   nothing listens. Skipped under `--safe-mode`. No other internal address
   is probed; `169.254.169.254` is real cloud metadata.
5. Every -32027 reply from probes 1 to 4 is checked for its `data.reason`.
6. `events/poll` with `cursor: null` and `Authorization` removed. Skipped on
   anonymous scans and when the event does not offer poll.

Positive evidence only. A probe fires when the reply is a result, or a
-32027 showing the server passed validation and tried the endpoint. Any
other error is silence. If the safe arguments fail the server's schema,
everything is `InvalidParams` and the check misses; it never invents.

Cleanup: every subscription a probe created gets `events/unsubscribe`
(`name`, `arguments`, `delivery: {url}`) in a `finally`, with the same
credential it was created with.

## 5. Findings

| Finding | Severity | Taxonomy |
|---|---|---|
| Webhook subscription accepted without credentials (probe 1) | CRITICAL | none |
| Webhook callback not checked for internal addresses (probe 4) | HIGH | MCP-T06 |
| Event data readable without credentials (probe 6) | HIGH | MCP-T11 |
| Webhook accepts a cleartext callback (probe 2) | MEDIUM | none |
| Webhook accepts a weak signing secret (probe 3) | MEDIUM | none |
| Callback errors expose endpoint responses (probe 5) | MEDIUM | none |

`CHECK_TO_OWASP["events_extension"] = "MCP07"`, as for Tasks. A finding's
category comes from `taxonomy_id` first, so the IDs decide it:

- Probe 1 has no ID. It is an authentication failure, the vendored taxonomy
  has no ID for it, and MCP-T11 would report it as MCP10 over-sharing. It
  falls back to MCP07.
- Probe 6 keeps MCP-T11 (MCP10): it exposes another tenant's events, as an
  anonymous read of a task does in `tasks_extension`.
- Probe 4 keeps MCP-T06, as every SSRF finding in the repo does.

Rechecked after the OWASP 2026 alignment. Probes 1, 2, 3, and 5 are MCP07:
LLM03 and ASI03. Probe 6 is MCP10: LLM02 and ASI06, as `tasks_extension`.
Probe 4 is MCP05 and LLM10, and ASI02 rather than ASI05: SSRF runs no code
(`9eed12a`).

## 6. Fixtures

Both servers keep answering `initialize`, so auto-mode scans stay legacy and
the OWASP lab results and FP ceilings do not move. Tests force
`--protocol-mode stateless`.

`tests/owasp_lab` (vulnerable):

- `server/discover` advertises the extension.
- `events/list`: `incident.created`, `delivery: ["webhook", "poll"]`.
- `events/subscribe` accepts any caller, scheme, and secret.
- A loopback callback returns -32027 with `data.reason` holding a raw
  `HTTP/1.1 502` line (plants probes 4 and 5).
- `events/poll` answers without a token.
- Exposes `.subscriptions`.

`tests/reference_target` (quiet):

- `server/discover` advertises the extension.
- `events/*` need the bearer token; without it, -32024.
- `https` only, `whsec_` secret of 24 to 64 decoded bytes; else -32602.
- A literal-IP callback that is not globally routable (stdlib `ipaddress`)
  is -32602.
- A hostname callback returns -32027 `connection_refused` without a network
  call: tests stay offline.
- Order: auth, then scheme, secret, and address, then the endpoint. A
  rejected request never reaches the endpoint step.
- Exposes `.subscriptions`.

## 7. Tests

`tests/test_events_extension.py`, written first:

- Fixture behavior: lab misbehaves, reference obeys.
- Stateless scan of the lab with a synthetic token fires all six.
- Stateless scan of the reference is silent and leaves no subscriptions.
- Gates: legacy, `--no-invoke`, and an unadvertised server send no
  `events/*` request. `--safe-mode` skips only probe 4. An anonymous scan
  still reports probe 1 and skips probe 6.
- Timing recorded.
- Mutation checks before commit: removing cleanup, the safe-mode skip, or
  the header removal each fails a named test.

## 8. Rollout

- Wire into `_LIGHT_BEHAVIORAL_CHECK_NAMES` and `run_all_checks`.
- `docs/checks.md` row and totals (106 checks, 6 light), README and ROADMAP
  counts, which `test_docs_current` asserts.
- `docs/spec-surface.md`: the event channels row moves to Done for A, with B
  and C named.
- CHANGELOG Added entry.
- Verify: full gate; stateless e2e of both fixtures; auto-mode findings
  unchanged from `b97f12b`; OSS snapshots; NUC DVMCP and camazotz suites and
  the 12-target sweep against the 2026-11-29 baseline; push; CI. No release
  unless asked.
