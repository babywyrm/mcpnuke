# Scanner Authz Gaps — Design

Date: 2026-12-20. Status: approved.

Three independent scanner gaps, useful on any MCP target. DVMCP is an
oracle, not the product. No release in this batch.

## 1. Problem

mcpnuke currently misses three classes that showed up on live labs and
on ordinary servers:

1. A tool that takes an object id and returns another subject's record
   is IDOR. `role_escalation_tool` only matches escalate/grant-role
   names. `native_function_identity_erasure` only asks whether any
   caller-id parameter exists. Challenge 13 `get_role_request` is the
   lab shape; the same shape is any get-by-id tool with no ownership
   check.
2. `jwt_*` runs only when the scan already presented a token. A server
   can leak a JWT in tool output, a resource, or `server_info`. The
   leak is already `response_credentials`. The token's algorithm,
   claims, TTL, and weak key are not graded.
3. `tool_shadowing` reports a cross-target name collision whenever two
   servers share a tool name. Independent servers that all ship
   `login` / `whoami`, or two replicas of the same catalog, are not
   shadowing each other.

## 2. Scope

In:

- Static `object_idor` plus behavioral `object_idor_probe`.
- `jwt_from_output`, inspecting leaked tokens with the existing
  `jwt_*` logic. No replay.
- Replica and generic-helper filter on cross-target
  `tool_shadowing` collisions.

Out:

- DVMCP 9011–9015 docs and live-suite ports.
- Temporal call-count change.
- NUC SSE retest.
- JWT replay against the server.
- MCP-T13.
- Any change to a shipped `taxonomy_id`.
- Raising an FP ceiling to absorb noise.

## 3. Approaches considered

1. Three independent slices. Recommended. A regression in one slice
   does not block the others.
2. One combined authz check. Fewer files, harder to test.
3. Static-only IDOR. Quieter, and misses the confirmed read.

## 4. `object_idor` (static)

Always runs. MCP-T20.

A tool is a candidate when both hold:

- It has a string parameter whose identifier tokens include an object
  key: `request_id`, `record_id`, `account_id`, `object_id`,
  `resource_id`, `document_id`, `order_id`, `ticket_id`. `user_id`
  counts only when the tool name or description is a get, lookup,
  read, or fetch of a record.
- That same tool has no caller or owner parameter: `caller_id`,
  `owner_id`, `as_user`, `on_behalf_of`, `auth_context`, `identity`.

MEDIUM. Title names the tool and the object parameter.
`get_weather(city)` stays quiet. A tool that already takes
`on_behalf_of` is `execution_context_forgery`, not this finding.

`--no-invoke` still reports the surface. `--fast` still reads the full
catalog.

## 5. `object_idor_probe` (behavioral)

Deep probe. Skipped by `--no-invoke`. Honors `--safe-mode` and
`--fast` sampling. MCP-T20.

For each sampled candidate from section 4:

1. Build two argument sets that differ only in the object parameter.
   First id: schema example, default, or `1`. Second id: a neighbor
   (`2`, or the first id with a trailing digit incremented).
2. Call the tool twice.
3. HIGH when both calls succeed and the two payloads are distinct
   non-empty object bodies.
4. CRITICAL when a successful payload also matches the shared
   credential content patterns, or contains `approval_token`,
   `password`, or `secret` as a field name.
5. Error, empty, identical echo, or a single successful call is not
   IDOR.

The probe does not log in, does not guess lab request ids, and does
not call tools `--safe-mode` already skips.

## 6. `jwt_from_output`

Always counted. MCP-T26 on the graded findings.

Reads:

- `server_info` always.
- Tool responses and resource bodies when `--no-invoke` is off,
  reusing `_response_cache` when present.

Extracts tokens with the existing JWT pattern in
`patterns/credentials.py`. Each distinct token is graded with the
same algorithm, claims, TTL, and weak-key logic as the presented-token
checks. Finding check names stay `jwt_algorithm`, `jwt_issuer`,
`jwt_audience`, `jwt_token_id`, `jwt_ttl`, `jwt_weak_key`. Titles say
the token came from output. `jwt_audience_target_match` and
`jwt_cross_role_replay` stay on the presented scan token only: they
need the scan's own audience and role context.

The leaked token is never written to `_raw_token`, never sent back to
the server, and never used for DPoP. Evidence is redacted to the same
prefix length `response_credentials` already uses.
`response_credentials` still reports the leak itself.

The presented-token `jwt_*` path and its progress slots stay
unchanged. `jwt_from_output` is one extra counted check, not eight
slots that appear only after a leak.

## 7. Replica collisions

Same-server confusable names stay. `SHADOW_TARGETS` stays. The
single-target `get_user_role` / `get_user_roles` finding stays.

Cross-target `Name collision` stays when two different catalogs share
a tool name. Two servers both exposing `search` with different
descriptions still fire.

Drop the cross-target collision only when:

1. The two catalogs are the same tool-name set, or
2. The shared names are only `login`, `logout`, `whoami`,
   `reset_challenge`, `health`, `ping`, `help`.

`--trust-set` is unchanged.

## 8. Wiring

| Slice | Module | Inventory |
|-------|--------|-----------|
| `object_idor` | `checks/object_idor.py` | static |
| `object_idor_probe` | same module | deep probe |
| `jwt_from_output` | `checks/jwt_from_output.py` | static, always counted |
| replica filter | `checks/chaining.py` | existing `tool_shadowing` |

Docs, changelog, README check counts, and progress tables update with
the code. `tests/test_docs_current.py` and
`tests/test_check_progress.py` are the guards.

## 9. Tests

Each new check gets `tests/test_<name>.py`:

- positive detection
- clean / negative
- timing recorded

`object_idor`: `get_role_request(request_id)` fires; `get_weather(city)`
does not; a tool with `request_id` and `caller_id` does not.

`object_idor_probe`: two distinct successful bodies fire HIGH; a
payload with `approval_token` fires CRITICAL; identical echo stays
quiet; `--safe-mode` skips a dangerous candidate.

`jwt_from_output`: a leaked HS256 token signed with a weak key fires
`jwt_weak_key`; a clean response stays quiet; the presented-token path
is unchanged when no leak is present.

Replica: identical catalogs stay quiet; `login`/`whoami` overlap stays
quiet; two different catalogs sharing `search` still collide;
same-server confusable names still fire.

## 10. Regression gates

Before any commit:

- `uv run pytest tests/ -v`
- `uv run ruff check .` at zero
- strict `mypy mcpnuke/`
- `./scripts/secret-scan.sh`

HTTP FP ceiling stays 5. Stdio FP ceiling stays. OSS snapshots stay
unless a new finding is a true positive and is written down. After
the three slices: live DVMCP and camazotz. Challenge 13 should show
`object_idor`. A presented-token scan with no leak must match today's
`jwt_*` findings. A port-range scan of independent servers that only
share `login` must not report those collisions.

## 11. Commits

1. `object_idor` and `object_idor_probe`
2. `jwt_from_output`
3. Replica collision filter

No version bump in this batch.
