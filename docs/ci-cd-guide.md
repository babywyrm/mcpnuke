# CI/CD Pipeline Integration

Run mcpnuke as a security gate in your CI/CD pipeline. Fail builds on
CRITICAL findings, generate nullfield policy, and track regressions.

mcpnuke's own CI (`tests.yml`) dogfoods the CLI against the in-repo
reference target (`tests/test_cli_dogfood.py`) and the OWASP lab
(`tests/test_owasp_cli.py`). The lab step prints the alignment and
appends a category table to the job summary. The reusable workflow
below is for scanning *your* MCP server; it is `workflow_call` only.

`--sarif` writes SARIF 2.1.0. CRITICAL and HIGH are `error`, MEDIUM is
`warning`, LOW is `note`. Each result's `properties` carries `impact`,
`fix`, and `verify`: the same static text as the console priority
action. The rule `help.text` repeats it for the first finding of that
check. Those words come from fixed templates, not from the finding's
title, detail, or evidence. There is no `fixes` edit. In the SARIF spec
a fix is a source change, and these findings describe a remote server.

---

## GitHub Actions (Recommended)

### Option A: Use the reusable workflow

```yaml
# .github/workflows/security.yml
name: MCP Security
on:
  pull_request:
    branches: [main]

jobs:
  scan:
    uses: babywyrm/mcpnuke/.github/workflows/mcp-security-scan.yml@main
    with:
      target: http://mcp-staging.internal:8080/mcp
      scan-mode: static        # static | claude | full
      fail-on: critical        # critical | high | medium | low | any | none
      generate-policy: true
    secrets:
      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
      MCP_AUTH_TOKEN: ${{ secrets.MCP_AUTH_TOKEN }}
```

**What it does:**
1. Installs mcpnuke in the runner
2. Downloads the previous baseline (if exists)
3. Scans the target MCP server
4. Compares against baseline for regressions
5. Generates nullfield policy artifact
6. Comments findings on the PR
7. Fails the PR if findings exceed threshold
8. Saves new baseline on main branch merges

### Option B: Inline workflow

```yaml
# .github/workflows/mcp-scan.yml
name: MCP Security Scan
on: [pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: Install mcpnuke
        run: pip install mcpnuke

      - name: Scan
        run: |
          mcpnuke --targets ${{ vars.MCP_TARGET }} \
            --fast --no-invoke \
            --fail-on high \
            --generate-policy policy.yaml \
            --json report.json \
            --sarif results.sarif

      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results.sarif

      - name: Upload artifacts
        uses: actions/upload-artifact@v4
        with:
          name: security-scan
          path: |
            report.json
            results.sarif
            policy.yaml
```

---

## GitLab CI

```yaml
# .gitlab-ci.yml
mcp-security-scan:
  stage: test
  image: python:3.12-slim
  script:
    - pip install mcpnuke
    - mcpnuke --targets $MCP_TARGET
        --fast --no-invoke
        --fail-on high
        --generate-policy policy.yaml
        --json report.json
        --sarif results.sarif
  artifacts:
    paths:
      - report.json
      - results.sarif
      - policy.yaml
    reports:
      sast: results.sarif
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
```

---

## Generic CI (Jenkins, CircleCI, etc.)

```bash
#!/bin/bash
# ci-scan.sh — run in any CI environment

set -e

pip install mcpnuke

# Scan with --fail-on controlling exit code (no shell parsing needed)
mcpnuke --targets "$MCP_TARGET" \
  --fast --no-invoke \
  --fail-on high \
  --generate-policy policy.yaml \
  --json report.json \
  --sarif results.sarif

# Exit 0 = clean, 1 = findings >= HIGH, 2 = scanner error
echo "Scan complete. See report.json and results.sarif."
```

---

## Scan Modes for CI

| Mode | Flag | Time | Cost | When to Use |
|------|------|------|------|-------------|
| Static | `--fast --no-invoke` | <1s | $0 | Every PR (default) |
| AI-enhanced | `--fast --no-invoke --claude` | ~25s | ~$0.05 | Weekly deep scan |
| Full behavioral | `--fast` | 90s+ | ~$0.20 | Pre-release gate |

**Recommendation:** Run static on every PR (instant, free). Run Claude-enhanced
weekly or on release branches. Run full behavioral only before production deploys.

---

## Baseline Management

```bash
# Save baseline after a clean main branch scan
mcpnuke --targets $TARGET --fast --no-invoke \
  --save-baseline baseline.json

# On PRs, compare against baseline
mcpnuke --targets $TARGET --fast --no-invoke \
  --baseline baseline.json

# New findings not in the baseline = regressions
# Resolved findings = improvements
```

Store `baseline.json` as a CI artifact or commit it to the repo.

### Priority-action / policy goldens (Slice D)

Unit CI also runs offline fixtures under `tests/fixtures/scans/` via
`tests/test_lab_baselines.py`. These are **not** differential baselines —
they freeze the contracts that proved chains outrank capability spam and that
`--generate-policy` still emits DENY(sink)+HOLD(source*). Regenerate fixtures
from Camazotz/DVMCP scans when intentionally changing those contracts; do not
point them at golden-image VMs.

---

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `MCP_TARGET` | Yes | URL of the MCP server to scan |
| `ANTHROPIC_API_KEY` | No | For `--claude` mode only |
| `MCP_AUTH_TOKEN` | No | Bearer token for authenticated MCP servers |

---

## Policy Artifact

When `--generate-policy` is used, the output `policy.yaml` is a
ready-to-apply NullfieldPolicy. In a GitOps workflow:

```bash
# CI generates the policy
mcpnuke --targets $TARGET --generate-policy suggested-policy.yaml

# Developer reviews and applies
kubectl apply -f suggested-policy.yaml

# Or commit to repo for GitOps
cp suggested-policy.yaml deploy/nullfield/policy.yaml
git add deploy/nullfield/policy.yaml
git commit -m "security: apply mcpnuke-recommended policy"
```

---

## OWASP Alignment in CI

Every `--json report.json` output automatically carries structured OWASP
alignment summaries (`owasp_agentic`, `owasp_mcp`, and `owasp_llm`) alongside
raw findings and `priority_actions`. Pass `--owasp-agentic --owasp --by-lane`
to also print the tables in job logs:

```bash
mcpnuke --targets "$MCP_TARGET" \
  --no-invoke \
  --owasp-agentic --owasp --by-lane \
  --json report.json \
  --fail-on high
```

In GitHub Actions or GitLab CI, inspect categories directly with `jq` (for
example, to publish a per-category badge or gate on specific OWASP Agentic
categories such as `ASI05` RCE or `ASI09` annotation deception):

```bash
# List OWASP Agentic (2026) categories with findings
jq -r '.owasp_agentic.owasp_agentic | to_entries[] | select(.value.finding_count > 0) | "\(.key) (\(.value.name)): \(.value.finding_count) \(.value.severity_tally)"' report.json
```

Full vulnerability primer and exact check-to-OWASP tables:
**[docs/owasp-alignment.md](owasp-alignment.md)**.

---

## Cross-Project Coverage Reports

Use `--coverage-report` in CI to publish a per-lane coverage diff against
a running camazotz instance (typically a staging deployment exposing
`/api/lanes` schema v1). Vocabulary follows
[ADR 0001](https://github.com/babywyrm/camazotz/blob/main/docs/adr/0001-five-transport-taxonomy.md)
(transports A–E).

```bash
mcpnuke --targets "$MCP_TARGET" \
  --fast --no-invoke \
  --coverage-report "$CAMAZOTZ_URL" \
  --json report.json
```

**Exit code semantics for `--coverage-report`:** the flag is
**diagnostic-only** and does **not** influence mcpnuke's exit code.
Uncovered lanes, schema mismatches, and even HTTP failures fetching
`<CAMAZOTZ_URL>/api/lanes` are printed in red but the scan still exits
based purely on finding severity:

| Code | Meaning |
|------|---------|
| `0` | Clean scan — no findings at or above `--fail-on` threshold (default: HIGH) |
| `1` | At least one finding at or above threshold |
| `2` | Scanner error (target unreachable, invalid args, unhandled exception) |

If you want a CI gate that fails when camazotz declares lanes mcpnuke
isn't covering yet, post-process the `--json` report or the printed
"widest gap" line — don't rely on the exit code to encode that signal.

**`--claude` in coverage workflows:** `--claude` still **fails loud**
when `ANTHROPIC_API_KEY` is unset (exit `2` *before* any scan runs). If
your CI matrix lacks the key, drop `--claude` rather than expecting
silent degradation; mcpnuke will not run a `[cloud-stub]`-style fallback.

---

## mcpnuke-runner (HTTP job API)

`mcpnuke-runner` is an optional FastAPI service (install the `server`
extra) that wraps mcpnuke in an asynchronous HTTP job API. Each scan runs
in its own subprocess with a hard wall-clock cap, so a hung target cannot
stall the service.

```
POST /scans → {id, status}        submit a scan (202)
GET  /scans/{id} → ScanJob        poll; report/by_lane/coverage when done
GET  /scans → [ScanJob]           list jobs, newest first
GET  /health → {status, version, active_jobs}
```

```bash
# Run
mcpnuke-runner                       # or: uvicorn mcpnuke.server.app:app

# Submit + poll
curl -X POST http://localhost:8090/scans -H "Content-Type: application/json" \
  -d '{"target": "http://mcp-server:8080/mcp", "depth": "fast"}'
curl http://localhost:8090/scans/<id>
```

`ScanRequest` fields: `target` (required), `depth` (`fast` | `standard` |
`deep`), `safe_mode` (default true), `timeout` (1–120s, default 25),
`max_seconds` (5–1800s wall-clock cap, default from env), `coverage_url`
(optional camazotz base URL for a cross-project coverage report),
`auth_token` (bearer token forwarded to the target; never returned by the
API — job responses redact it).

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `MCPNUKE_RUNNER_HOST` | `127.0.0.1` | Bind address. Any non-loopback address needs `MCPNUKE_RUNNER_TOKEN` or `MCPNUKE_RUNNER_ALLOW_OPEN=1` |
| `MCPNUKE_RUNNER_PORT` | `8090` | Port |
| `MCPNUKE_RUNNER_WORKERS` | `2` | Concurrent scan subprocesses |
| `MCPNUKE_RUNNER_JOB_TIMEOUT` | `180` | Default wall-clock cap (seconds) |
| `MCPNUKE_RUNNER_LOG_LEVEL` | `info` | Uvicorn log level |
| `MCPNUKE_RUNNER_CORS` | unset | Browser origins allowed to call the API (comma-separated). Unset allows none |
| `MCPNUKE_RUNNER_TOKEN` | unset | When set, `/scans` requires `Authorization: Bearer <token>`. `/health` stays open |
| `MCPNUKE_RUNNER_ALLOW_OPEN` | unset | `1` lets `mcpnuke-runner` listen beyond loopback with no token |

> **Security warning:** with `MCPNUKE_RUNNER_TOKEN` unset the runner has
> **no authentication**. Anyone who can reach it can aim scans at internal
> targets and read the reports. `mcpnuke-runner` therefore refuses to
> listen beyond loopback without the token unless
> `MCPNUKE_RUNNER_ALLOW_OPEN=1` says the network is yours. Started as
> `uvicorn mcpnuke.server.app:app`, that check does not run, because
> uvicorn owns the bind; set the token.

