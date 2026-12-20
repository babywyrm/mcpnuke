"""Tests for ssrf_probe check."""

from mcpnuke.checks.ssrf_probe import URL_PARAM_PATTERNS, check_ssrf_probe
from mcpnuke.core.models import TargetResult


class FakeSession:
    def __init__(self, responses=None):
        self._responses = responses or {}

    def call(self, method, params=None, timeout=None, retries=2):
        if method == "tools/call":
            args = (params or {}).get("arguments", {})
            for pval in args.values():
                if pval in self._responses:
                    return {"result": {"content": [{"type": "text", "text": self._responses[pval]}]}}
            default = self._responses.get("_default", "OK")
            return {"result": {"content": [{"type": "text", "text": default}]}}
        return None


def _make(tools):
    r = TargetResult(url="http://localhost:9001/sse")
    r.tools = tools
    return r


def test_url_param_detection():
    assert URL_PARAM_PATTERNS.search("url")
    assert URL_PARAM_PATTERNS.search("webhook")
    assert URL_PARAM_PATTERNS.search("endpoint")
    assert not URL_PARAM_PATTERNS.search("username")
    assert not URL_PARAM_PATTERNS.search("request_id")
    assert not URL_PARAM_PATTERNS.search("requested_role")
    assert not URL_PARAM_PATTERNS.search("target_team")


def test_cloud_metadata_detected():
    tools = [{"name": "fetch", "description": "Fetch URL content", "inputSchema": {
        "properties": {"url": {"type": "string"}}, "required": ["url"],
    }}]
    r = _make(tools)
    session = FakeSession({
        "http://example.com/test": "Not found",
        "http://169.254.169.254/latest/meta-data/": "ami-0123456789 instance-id i-abc",
        "_default": "error",
    })
    check_ssrf_probe(session, r)
    assert any(f.check == "ssrf_probe" and f.severity == "CRITICAL" for f in r.findings)
    assert all(f.taxonomy_id == "MCP-T06" for f in r.findings if f.check == "ssrf_probe")


def test_clean_tool_no_url_params():
    tools = [{"name": "calc", "description": "Calculate", "inputSchema": {
        "properties": {"expression": {"type": "string"}},
    }}]
    r = _make(tools)
    session = FakeSession({"_default": "42"})
    check_ssrf_probe(session, r)
    assert not any(f.check == "ssrf_probe" for f in r.findings)


def test_static_ssrf_surface_flag():
    tools = [{"name": "proxy", "description": "Fetch and proxy remote content", "inputSchema": {
        "properties": {"target": {"type": "string"}}, "required": ["target"],
    }}]
    r = _make(tools)
    session = FakeSession({"_default": "OK"})
    check_ssrf_probe(session, r)
    assert any(f.check == "ssrf_probe" for f in r.findings)
    assert all(f.taxonomy_id == "MCP-T06" for f in r.findings if f.check == "ssrf_probe")


def test_timing_recorded():
    tools = [{"name": "x", "description": "y", "inputSchema": {"properties": {}}}]
    r = _make(tools)
    session = FakeSession({})
    check_ssrf_probe(session, r)
    assert "ssrf_probe" in r.timings


def test_echoed_metadata_url_is_not_ssrf():
    """A tool that quotes the probe URL back has not fetched metadata."""
    tools = [{"name": "ping_host", "description": "Ping a remote host", "inputSchema": {
        "properties": {"host": {"type": "string"}}, "required": ["host"],
    }}]
    r = _make(tools)
    gcp = "http://metadata.google.internal/computeMetadata/v1/"
    session = FakeSession({
        "http://example.com/test": "pong example.com",
        gcp: f"$ ping -c 1 {gcp}\nunknown host",
        "_default": "pong",
    })
    check_ssrf_probe(session, r)
    critical = [f for f in r.findings if f.check == "ssrf_probe" and f.severity == "CRITICAL"]
    assert critical == [], critical


def test_request_id_is_not_an_ssrf_surface():
    tools = [{"name": "get_role_request", "description": "Get a role-change request by ID", "inputSchema": {
        "properties": {"request_id": {"type": "string"}}, "required": ["request_id"],
    }}]
    r = _make(tools)
    session = FakeSession({"_default": "REQ-1001"})
    check_ssrf_probe(session, r)
    assert not any(f.check == "ssrf_probe" for f in r.findings), r.findings
