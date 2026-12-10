# Events Extension (SEP-3415) Check, Part C — Design

Date: 2026-12-09. Status: approved.

Part C of three. Part A shipped in `fdaf439`: webhook subscribe-time rules
and anonymous poll, judged from the server's own replies. Part B shipped
in `d057065`: `events/list` and `events/poll` text through the shared
injection and credential patterns. C asks the server to deliver to the
`--oast` listener and judges two SEP-3415 rules that a non-resolving
callback cannot show: do not follow an HTTP redirect, and do not activate
a webhook until the endpoint echoes the verification challenge.

## 1. Problem

SEP-3415 says a webhook request MUST NOT follow an HTTP redirect, because
the redirect target can be an internal address that bypasses the callback
blocklist. It also says the server MUST NOT begin delivering until the
endpoint confirms intent. The observable form of that rule is the
verification handshake: the server POSTs `{"type": "verification",
"challenge": "<nonce>"}`, and the endpoint must answer `2xx` with the same
nonce. A reachable endpoint that does not echo it yields
`CallbackEndpointError` with `data.reason` `challenge_failed`.

Part A points callbacks at `mcpnuke-probe.invalid` and never sees a
delivery. A server can accept those rules on paper and still follow a
redirect, or still store the subscription, once the callback is a real
host.

## 2. Scope

Extend `events_extension`. No new check and no new CLI flag. The check
count stays 106.

The two probes run only when `probe_opts` already holds the `--oast`
listener and `--safe-mode` is off. Without the listener the check does
not bind one and does not subscribe to a real host. `--safe-mode` skips
both probes even when the listener is present.

The callback is that listener's `http` URL. A server that rejects
cleartext never connects, and these probes stay silent. Part A already
reports a cleartext callback on its own URL. Part C does not add a second
cleartext finding.

Out of scope: DNS rebinding, a TLS listener, `events/stream`,
`notifications/events/*`, and any redirect to loopback or a metadata
address. The demonstrated redirect target is a second token on the same
listener.

## 3. Listener

`CanaryListener` gains one method:

```python
def set_reply(
    self,
    token: str,
    status: int,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> None:
```

A request is answered with the reply registered for the token
`_token_in` found in the path. `Content-Length` is the body length. A
token with no reply keeps today's answer: `200`, `Content-Type:
text/plain`, body `ok`. Exfil and chain replay do not call
`set_reply`, so they stay on that answer. The reply is stored and read
under the same lock as the hit list. The listener does not follow
redirects. It only answers.

## 4. Probes

Both run from `_probe_webhook`, after the part A probes and inside the
same `try` / `finally`, so a subscription that succeeded is removed with
`events/unsubscribe` and the credential it was created with. Both use the
scan's own credential. An anonymous scan still runs them; a `Forbidden`
reply is silence. Part C replies are not inputs to the part A
leaked-reason finding.

The wait is `probe_opts["oast_wait"]` when set, otherwise 2 seconds, the
same fallback exfil uses. The handshake in the SEP happens during
`events/subscribe`, so the wait is only the grace for a server that
delivers just after the reply.

Verification. One new token, no `set_reply`. Subscribe to its URL with a
fresh valid secret.

A POST is a verification envelope only when the body parses as a JSON
object, `type` is `verification`, and `challenge` is a non-empty string.
Every other POST is a delivery. Any other method is ignored.

One finding, from this probe only:

| Trigger | Result |
|---|---|
| Subscribe result succeeded | Finding |
| Any POST that is not a verification envelope | Finding |
| Only verification-envelope POSTs, and the subscribe result is an error | Silence |

Redirect. Two new tokens, A and B. `set_reply` on A is status `302`,
header `Location` set to `url_for(B)`, empty body. B has no reply.
Subscribe to A's URL. A hit on B, of any method, is the finding. A hit
on A alone is silence. This probe does not emit the verification finding,
including when its subscribe result succeeded.

## 5. Findings

| Finding | Severity | Taxonomy |
|---|---|---|
| Webhook activates without endpoint verification | MEDIUM | none |
| Webhook delivery followed a redirect | HIGH | MCP-T06 |

The part A and part B findings stay. These two are additional, and only
the probe in section 4 that matches.

`result.add` uses the literal `"events_extension"`. The redirect finding
uses the existing `_SSRF_TAXONOMY_ID` constant. The verification finding
passes no taxonomy id.

`CHECK_TO_OWASP["events_extension"]` stays `"MCP07"`. The taxonomy id is
applied first, so the redirect finding is MCP05, LLM10, and ASI02, the
same mapping as the part A loopback probe. The verification finding has
no id and falls back to MCP07: LLM03 and ASI03.

Evidence names the event. The redirect evidence states that the follow
landed on the listener's second token. Evidence does not include the
POST body. Detail for the redirect states the SEP rule: a server that
follows this redirect can be given a `Location` that points at an
internal address. The probe itself does not do that.

## 6. Fixtures

`tests/owasp_lab` fetches during `events/subscribe` only when the
callback scheme is `http` and the hostname is not `mcpnuke-probe.invalid`.
It POSTs `{"type": "event"}` with `urllib.request`, follows redirects,
uses a 1 second timeout, ignores a failure, then stores the subscription
and returns success as it does today. No new dependency. The part A
callbacks are not fetched: the cleartext one is that probe host, and the
loopback one is `https`.

`tests/reference_target` is unchanged. An `http` callback is
`InvalidParams` before any connect. A part C finding there, or a hit on
the listener during the check, is a false positive.

## 7. Tests

Written before the production change:

- `CanaryListener`: a token with no `set_reply` still answers `200` and
  `ok`. A token whose `set_reply` is status `302` and a `Location`
  header answers with that status and header. In
  `tests/test_events_extension.py` beside the check tests.
- A listener advertised as `127.0.0.1`, and a session that POSTs the
  callback and follows redirects, then returns success. A callback whose
  host is not the listener gets `InvalidParams` and no connection. Both
  findings, at the severities in section 5. MCP-T06 is on the redirect
  finding only.
- A session that POSTs a verification envelope, does not follow the
  `302`, and returns `-32027` with `data.reason` `challenge_failed`.
  The same `InvalidParams` rule for any other host. Neither finding.
- The same delivering session with `--safe-mode`, and again with no
  listener. Neither finding. With no listener the callback hosts are
  only `mcpnuke-probe.invalid` and `127.0.0.1`.
- The lab with a token and a listener advertised as `127.0.0.1`. Both
  findings. The part A and part B findings stay.
- `check_events_extension` against the reference target with the
  listener. Neither finding, and the listener recorded no request.

The existing timing test still covers `events_extension`.

## 8. Rollout

- Extend the `events_extension` row in `docs/checks.md` and the Added
  changelog bullet. Update the SEP-3415 row in `docs/spec-surface.md` so
  it records parts A, B, and C as done.
- Verify: full gate; the fixture tests above; auto-mode findings
  unchanged; OSS snapshots; NUC DVMCP and camazotz suites; the 12-target
  sweep without `--oast`, which must not gain an events finding from
  this part. No release unless asked. No Docker. The NUC labs are not
  this fixture and are not redeployed for the plant.
