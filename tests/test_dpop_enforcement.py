"""Tests for the DPoP enforcement probes (MCP-T43, RFC 9449).

The probes go through Session.post_raw() so the request carries the session's
own auth and lands on the real MCP endpoint. Both matter for the verdict: an
unauthenticated or misrouted request returns 401/404 for reasons that have
nothing to do with DPoP, which would read as "enforced" and hide the finding.
"""

import base64
import json
from unittest.mock import MagicMock

from mcpnuke.checks.dpop_enforcement import (
    DPOP_PROBES,
    _minimal_jwt,
    _probe_malformed_dpop,
    _probe_missing_htm_htu,
    _probe_no_dpop_header,
    dpop_probeable,
)
from mcpnuke.core.models import TargetResult

_URL = "http://target.invalid/mcp"
_ENDPOINT = "http://target.invalid/mcp"


def _run_table(result: TargetResult, session) -> None:
    """Run the probes the way run_all_checks does: gated, then the shared table."""
    if dpop_probeable(session):
        for _name, probe in DPOP_PROBES:
            probe(result, session)


def _resp(status: int):
    r = MagicMock()
    r.status_code = status
    return r


def _session(status: int = 200, post_url: str = _ENDPOINT):
    s = MagicMock()
    s.post_url = post_url
    s.post_raw.return_value = _resp(status)
    return s


def _dpop_aware_session(*statuses: int, post_url: str = _ENDPOINT):
    """A server that answers each probe differently.

    Needed for the only case where probes 2 and 3 carry information: a server
    that does reject proof-less requests (probe 1 → 401) but then accepts
    garbage in the proof it demanded.
    """
    s = MagicMock()
    s.post_url = post_url
    s.post_raw.side_effect = [_resp(code) for code in statuses]
    return s


def _enforcing(result: TargetResult) -> TargetResult:
    """Mark a result as having observed DPoP enforcement in probe 1.

    Probes 2 and 3 are gated on this. Called directly, they have no probe 1
    result to read, so the precondition has to be stated.
    """
    result.auth_context["_dpop_enforced"] = True
    return result


class _StdioLikeSession:
    """Mirrors StdioSession: a post_url, but no post_raw and no HTTP layer."""

    post_url = "stdio://server.py"

    def call(self, method, params=None, **kw):
        return None


# ── Transport capability predicate ────────────────────────────────────


class TestDpopProbeable:
    """The single source of truth for "can this transport carry a proof?".

    The orchestrator's progress gate and the probe loop both read this, so a
    drift between them is not expressible.
    """

    def test_http_session_with_a_resolved_endpoint(self):
        assert dpop_probeable(_session()) is True

    def test_missing_post_raw(self):
        """stdio has no HTTP layer for a proof header to live in."""

        class _NoPostRaw:
            post_url = _ENDPOINT

        assert dpop_probeable(_NoPostRaw()) is False

    def test_stdio_like_session_is_excluded_by_post_raw_not_post_url(self):
        """StdioSession sets a truthy stdio:// post_url; post_raw is the discriminator."""
        stdio = _StdioLikeSession()

        assert stdio.post_url, "fixture must keep a truthy post_url to be meaningful"
        assert dpop_probeable(stdio) is False

    def test_post_url_empty_string(self):
        """SSE before the handshake: the endpoint is not resolved yet."""
        assert dpop_probeable(_session(post_url="")) is False

    def test_post_url_none(self):
        assert dpop_probeable(_session(post_url=None)) is False

    def test_post_url_missing_entirely(self):
        class _NoPostUrl:
            def post_raw(self, *a, **kw):
                raise AssertionError("not called")

        assert dpop_probeable(_NoPostUrl()) is False

    def test_none_session(self):
        assert dpop_probeable(None) is False


# ── Transport gating ──────────────────────────────────────────────────


class TestTransportGating:
    def test_non_http_transport_is_skipped(self):
        """DPoP is an HTTP header mechanism; stdio has nothing to probe."""
        result = TargetResult(url="stdio://server.py", transport="stdio")

        _run_table(result, session=_StdioLikeSession())

        assert result.findings == []
        assert result.error == ""
        assert result.timings == {}

    def test_session_without_a_resolved_endpoint_is_skipped(self):
        """MCPSession has no post_url until the SSE handshake resolves one."""
        result = TargetResult(url=_URL)
        session = _session(200, post_url="")

        _run_table(result, session=session)

        assert result.findings == []
        assert session.post_raw.call_count == 0


# ── Request shape ─────────────────────────────────────────────────────


class TestRequestShape:
    def test_probes_target_the_mcp_endpoint_via_post_raw(self):
        """Regression: probes used to POST to the bare scheme://host base URL.

        run_all_checks passes base as scheme://netloc with no path, so those
        requests never reached the MCP endpoint and could not return 200.
        """
        session = _session(401)
        _run_table(TargetResult(url=_URL), session=session)

        assert session.post_raw.call_count == 3
        assert session.post.call_count == 0, "post() does not exist on real sessions"

    def test_first_probe_sends_no_dpop_header(self):
        session = _session(401)
        _probe_no_dpop_header(TargetResult(url=_URL), session)

        extra = session.post_raw.call_args.kwargs.get("extra_headers") or {}
        assert "DPoP" not in extra

    def test_second_probe_sends_a_malformed_proof(self):
        session = _session(401)
        _probe_malformed_dpop(_enforcing(TargetResult(url=_URL)), session)

        assert session.post_raw.call_args.kwargs["extra_headers"]["DPoP"] == "not.a.valid.jwt"

    def test_third_probe_sends_a_proof_without_htm_or_htu(self):
        session = _session(401)
        _probe_missing_htm_htu(_enforcing(TargetResult(url=_URL)), session)

        proof = session.post_raw.call_args.kwargs["extra_headers"]["DPoP"]
        payload = _decode_segment(proof.split(".")[1])
        assert "htm" not in payload
        assert "htu" not in payload

    def test_probes_send_a_valid_jsonrpc_body(self):
        session = _session(401)
        _run_table(TargetResult(url=_URL), session=session)

        for call in session.post_raw.call_args_list:
            payload = call[0][0]
            assert payload["jsonrpc"] == "2.0"
            assert payload["method"] == "tools/list"


# ── Detection logic (RFC 9449) ────────────────────────────────────────


class TestNoDpopHeaderProbe:
    def test_200_flags_not_enforced(self):
        result = TargetResult(url=_URL)
        _probe_no_dpop_header(result, _session(200))

        assert [f.check for f in result.findings] == ["dpop_not_enforced"]
        assert result.findings[0].severity == "MEDIUM"
        assert result.findings[0].taxonomy_id == "MCP-T43"

    def test_401_is_clean(self):
        result = TargetResult(url=_URL)
        _probe_no_dpop_header(result, _session(401))
        assert result.findings == []


class TestMalformedDpopProbe:
    def test_200_flags_not_validated(self):
        result = _enforcing(TargetResult(url=_URL))
        _probe_malformed_dpop(result, _session(200))

        assert [f.check for f in result.findings] == ["dpop_header_not_validated"]
        assert result.findings[0].severity == "HIGH"

    def test_401_is_clean(self):
        result = TargetResult(url=_URL)
        _probe_malformed_dpop(result, _session(401))
        assert result.findings == []


class TestMissingBindingProbe:
    def test_200_flags_binding_not_enforced(self):
        result = _enforcing(TargetResult(url=_URL))
        _probe_missing_htm_htu(result, _session(200))

        assert [f.check for f in result.findings] == ["dpop_binding_not_enforced"]
        assert result.findings[0].severity == "HIGH"

    def test_401_is_clean(self):
        result = TargetResult(url=_URL)
        _probe_missing_htm_htu(result, _session(401))
        assert result.findings == []


class TestRunAll:
    def test_server_without_dpop_reports_it_once(self):
        """Previously asserted all three findings, which encoded a bug.

        A server that does not implement DPoP returns 200 to every probe by
        construction, so probes 2 and 3 could not fail independently — they
        restated probe 1 twice more and inferred the proof header was
        "decorative" on a server that never claimed to support it. Three HIGH
        findings for one fact, on every plain-bearer server in existence.
        """
        result = TargetResult(url=_URL)
        _run_table(result, session=_session(200))

        assert [f.check for f in result.findings] == ["dpop_not_enforced"]

    def test_dpop_claiming_server_that_accepts_garbage_is_still_caught(self):
        """The case probes 2 and 3 exist for, and where they are damning."""
        result = TargetResult(url=_URL)
        _run_table(
            result, session=_dpop_aware_session(401, 200, 200)
        )

        assert {f.check for f in result.findings} == {
            "dpop_header_not_validated",
            "dpop_binding_not_enforced",
        }

    def test_compliant_server_is_clean(self):
        result = TargetResult(url=_URL)
        _run_table(result, session=_session(401))
        assert result.findings == []

    def test_timings_recorded(self):
        result = TargetResult(url=_URL)
        _run_table(result, session=_session(401))

        for probe in ("dpop_no_header", "dpop_malformed", "dpop_missing_binding"):
            assert probe in result.timings

    def test_findings_tagged_lane3_transport_a(self):
        result = TargetResult(url=_URL)
        _run_table(
            result, session=_dpop_aware_session(401, 200, 200)
        )

        assert all(f.lane == 3 for f in result.findings)
        assert all(f.transport == "A" for f in result.findings)
        assert all(f.taxonomy_id == "MCP-T43" for f in result.findings)


# ── Probe error handling ──────────────────────────────────────────────


class TestProbeErrorHandling:
    def test_transport_error_is_recorded_not_raised(self):
        """Regression: the handlers called .append() on a str field."""
        session = _session()
        session.post_raw.side_effect = RuntimeError("connection refused")

        result = TargetResult(url=_URL)
        _run_table(result, session=session)

        assert "connection refused" in result.error
        assert result.findings == []

    def test_each_probe_records_its_own_error(self):
        session = _session()
        session.post_raw.side_effect = RuntimeError("boom")

        # Driven probe by probe rather than through the chain: a probe 1 that
        # raises never establishes whether DPoP is enforced, so probes 2 and 3
        # correctly decline to run and would record nothing.
        result = _enforcing(TargetResult(url=_URL))
        _probe_no_dpop_header(result, session)
        _probe_malformed_dpop(result, session)
        _probe_missing_htm_htu(result, session)

        for probe in ("dpop_no_header", "dpop_malformed", "dpop_missing_binding"):
            assert probe in result.error, f"{probe} missing from {result.error!r}"

    def test_error_notes_accumulate_without_clobbering(self):
        result = TargetResult(url=_URL)
        result.note_error("earlier failure")

        session = _session()
        session.post_raw.side_effect = RuntimeError("boom")
        _probe_no_dpop_header(result, session)

        assert "earlier failure" in result.error
        assert "boom" in result.error

    def test_error_is_still_a_flat_string(self):
        session = _session()
        session.post_raw.side_effect = RuntimeError("boom")

        result = TargetResult(url=_URL)
        _run_table(result, session=session)

        assert isinstance(result.error, str)


# ── Proof construction ────────────────────────────────────────────────


def _decode_segment(seg: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


class TestMinimalJwt:
    def test_is_three_segment_jwt(self):
        assert len(_minimal_jwt().split(".")) == 3

    def test_includes_htm_and_htu_by_default(self):
        payload = _decode_segment(_minimal_jwt().split(".")[1])
        assert payload["htm"] == "POST"
        assert "htu" in payload

    def test_omits_claims_when_disabled(self):
        proof = _minimal_jwt(include_htm=False, include_htu=False)
        payload = _decode_segment(proof.split(".")[1])
        assert "htm" not in payload
        assert "htu" not in payload

    def test_header_declares_dpop_type(self):
        header = _decode_segment(_minimal_jwt().split(".")[0])
        assert header["typ"] == "dpop+jwt"
