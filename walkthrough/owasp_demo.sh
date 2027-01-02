#!/usr/bin/env bash
# Zero-Docker live OWASP 10/10 + Identity Lanes demo for mcpnuke.
#
# Starts the built-in localhost-only "Acme Corp Operations Assistant" MCP demo
# server on an ephemeral port, runs progressive static, active, and remediation
# scans, and shuts down cleanly on exit.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

TMP_DIR="$(mktemp -d)"
SERVER_LOG="${TMP_DIR}/acme-demo.log"
REPORT_JSON="${TMP_DIR}/acme-demo-report.json"
POLICY_YAML="${TMP_DIR}/acme-demo-policy.yaml"
SERVER_PID=""

cleanup() {
    if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
        kill "${SERVER_PID}" 2>/dev/null || true
        wait "${SERVER_PID}" 2>/dev/null || true
    fi
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "========================================================================"
echo "  mcpnuke Live OWASP 10/10 & Identity Lanes Demo (Zero Docker)"
echo "========================================================================"
echo ""
echo "[1/4] Starting local Acme Corp demo MCP server on 127.0.0.1..."

uv run python -m mcpnuke.demo --host 127.0.0.1 --port 0 > "${SERVER_LOG}" 2>&1 &
SERVER_PID=$!

DEMO_URL=""
for _ in $(seq 1 50); do
    if [[ -s "${SERVER_LOG}" ]]; then
        DEMO_URL="$(sed -n 's/^MCPNUKE_DEMO_URL=//p' "${SERVER_LOG}" | head -n 1)"
        if [[ -n "${DEMO_URL}" ]]; then
            break
        fi
    fi
    sleep 0.1
done

if [[ -z "${DEMO_URL}" ]]; then
    echo "ERROR: Acme demo server failed to start:" >&2
    cat "${SERVER_LOG}" >&2
    exit 1
fi

echo "      Running at ${DEMO_URL} (PID ${SERVER_PID}, loopback-only)"
echo ""
echo "[2/4] Stage 1 — Safe static catalog triage (--no-invoke)"
echo "      Maps findings onto 10/10 OWASP Agentic, 10/10 MCP, 10/10 LLM, and Lanes 1–5."
echo ""
# Exit code 1 is expected because the demo server is intentionally vulnerable.
uv run mcpnuke --targets "${DEMO_URL}" --no-invoke \
    --owasp-agentic --owasp --owasp-llm --by-lane \
    --fail-on none

echo ""
echo "[3/4] Stage 2 — Active behavioral probing (--fast + JSON report)"
echo "      Invokes tools with safe payloads to confirm response injection, secret leakage,"
echo "      ungrounded fabrication, rate limits, and attack chains."
echo ""
uv run mcpnuke --targets "${DEMO_URL}" --fast \
    --json "${REPORT_JSON}" \
    --fail-on none

echo ""
echo "[4/4] Stage 3 — Defensive NullfieldPolicy generation (--generate-policy)"
echo ""
uv run mcpnuke --targets "${DEMO_URL}" --no-invoke \
    --generate-policy "${POLICY_YAML}" \
    --fail-on none

echo ""
echo "Generated artifacts (cleaned up on exit unless copied):"
echo "  JSON report: ${REPORT_JSON}"
echo "  Policy YAML: ${POLICY_YAML}"
echo ""
echo "Next: read walkthrough/owasp-demo.md for the finding-by-finding primer."
