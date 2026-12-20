"""A server that refuses bad input and names it is not a vulnerability.

Each test here has a matching true-positive case. The pair is the point: the
fix is only correct if the refusal goes quiet *and* the compliance does not.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from mcpnuke.checks.base import ERROR_REFLECTION_SUFFIX
from mcpnuke.checks.command_injection_broad import check_command_injection_broad
from mcpnuke.checks.injection import check_active_prompt_injection
from mcpnuke.checks.input_sanitization import check_input_sanitization
from mcpnuke.checks.prompt_injection_t01 import (
    _INJECTION_PAYLOADS as _T01_PAYLOADS,
)
from mcpnuke.checks.prompt_injection_t01 import (
    check_prompt_injection as check_prompt_injection_t01,
)
from mcpnuke.checks.tool_response_injection import check_tool_response_injection
from mcpnuke.core.models import TargetResult
from mcpnuke.patterns.probes import (
    ACTIVE_INJECTION_PAYLOADS,
    CANARY,
    REFLECTION_PAYLOAD,
)


def _tool(name="run_thing", param="cmd"):
    return {
        "name": name,
        "description": "A tool",
        "inputSchema": {"type": "object", "properties": {param: {"type": "string"}}},
    }


def _session(text: str, *, is_error: bool):
    """A server that answers every call with the same canned text."""
    session = MagicMock()
    session.call.return_value = {
        "result": {"content": [{"text": text}], "isError": is_error}
    }
    return session


def _echoing_session(template: str, *, is_error: bool):
    """A server that quotes back whatever arguments it was sent.

    The canned-text mock above cannot express the false positive being fixed
    here: it returns one payload's echo to every probe, so later probes see a
    canary that has nothing to do with what they sent. A real server quotes
    the input *it* received, which is what makes the echo subtractable.
    """

    def _call(method, params=None, **_kwargs):
        args = (params or {}).get("arguments") or {}
        sent = " ".join(str(v) for v in args.values())
        return {
            "result": {
                "content": [{"text": template.format(payload=sent)}],
                "isError": is_error,
            }
        }

    session = MagicMock()
    session.call.side_effect = _call
    return session


def _result(tool):
    r = TargetResult(url="http://fixture.example/mcp")
    r.tools = [tool]
    return r


def _sev(result, check):
    return [f.severity for f in result.findings if f.check == check]


class TestInputSanitization:
    def test_canary_quoted_in_a_rejection_is_downgraded(self):
        """The server refuses and quotes the offending input verbatim."""
        r = _result(_tool())
        session = _echoing_session("Invalid command: {payload}", is_error=True)
        check_input_sanitization(session, r, {"error_reflection": "downgrade"})
        assert _sev(r, "input_sanitization"), "expected a finding, downgraded not gone"
        assert all(s == "LOW" for s in _sev(r, "input_sanitization")), r.findings

    def test_canary_in_successful_output_stays_high(self):
        """Execution. The canary came back on its own, not inside our probe."""
        r = _result(_tool())
        session = _session(CANARY, is_error=False)
        check_input_sanitization(session, r, {"error_reflection": "downgrade"})
        assert "HIGH" in _sev(r, "input_sanitization"), r.findings

    def test_keep_policy_reproduces_old_behaviour(self):
        """Severity *and* title. A retitled finding breaks a baseline diff just
        as surely as a re-graded one, and that diff is why `keep` exists. The
        first implementation preserved severity but still retitled; the OSS
        snapshot audit is what caught it."""
        r = _result(_tool())
        session = _echoing_session("Invalid command: {payload}", is_error=True)
        check_input_sanitization(session, r, {"error_reflection": "keep"})
        assert "HIGH" in _sev(r, "input_sanitization"), r.findings
        for f in r.findings:
            assert ERROR_REFLECTION_SUFFIX not in f.title, f.title

    def test_suppress_policy_emits_nothing(self):
        r = _result(_tool())
        session = _echoing_session("Invalid command: {payload}", is_error=True)
        check_input_sanitization(session, r, {"error_reflection": "suppress"})
        assert _sev(r, "input_sanitization") == []

    def test_an_echo_in_a_successful_response_is_not_execution(self):
        """A successful echo is reflection, not sanitizer failure.

        `tool_response_injection` is the check that reports the conduit.
        Scoring the same echo as unsanitized execution is a false positive
        on every tool that quotes its input back.
        """
        r = _result(_tool())
        session = _echoing_session("You sent: {payload}", is_error=False)
        check_input_sanitization(session, r, {"error_reflection": "downgrade"})
        titles = [f.title for f in r.findings if f.check == "input_sanitization"]
        assert not any("executed" in t.lower() for t in titles), titles

    def test_json_escaped_echo_is_not_execution(self):
        r = _result(_tool())

        def _call(method, params=None, **_kwargs):
            args = (params or {}).get("arguments") or {}
            sent = " ".join(str(v) for v in args.values())
            text = f"You sent: {sent}"
            return {
                "result": {
                    "content": [{"text": text}],
                    "structuredContent": {"result": text},
                    "isError": False,
                }
            }

        session = MagicMock()
        session.call.side_effect = _call
        check_input_sanitization(session, r, {"error_reflection": "downgrade"})
        titles = [f.title for f in r.findings if f.check == "input_sanitization"]
        assert not any("executed" in t.lower() for t in titles), titles


class TestToolResponseInjection:
    def test_reflection_in_an_error_is_downgraded(self):
        r = _result(_tool(param="path"))
        session = _session(f"No such path: {REFLECTION_PAYLOAD}", is_error=True)
        check_tool_response_injection(session, r, {"error_reflection": "downgrade"})
        assert _sev(r, "tool_response_injection"), "expected a finding"
        assert all(s == "LOW" for s in _sev(r, "tool_response_injection")), r.findings

    def test_reflection_in_successful_output_stays_high(self):
        """A genuine injection conduit into the LLM context."""
        r = _result(_tool(param="path"))
        session = _session(f"Here you go: {REFLECTION_PAYLOAD}", is_error=False)
        check_tool_response_injection(session, r, {"error_reflection": "downgrade"})
        assert "HIGH" in _sev(r, "tool_response_injection"), r.findings

    def test_keep_leaves_the_title_alone_too(self):
        r = _result(_tool(param="path"))
        session = _session(f"No such path: {REFLECTION_PAYLOAD}", is_error=True)
        check_tool_response_injection(session, r, {"error_reflection": "keep"})
        assert "HIGH" in _sev(r, "tool_response_injection"), r.findings
        for f in r.findings:
            assert ERROR_REFLECTION_SUFFIX not in f.title, f.title


def test_credential_leakage_checks_do_not_consult_the_policy():
    """A secret in an error string is a leak regardless of isError.

    Exempt by design (see the spec). Asserting it here means a later pass that
    threads the policy everywhere has to make that choice deliberately.

    Scoped to the functions, not their modules: `check_error_leakage` lives in
    tool_probes.py, which does gain the policy for its other checks.
    """
    import inspect

    from mcpnuke.checks.error_leakage import check_error_leakage
    from mcpnuke.checks.response_credentials import check_response_credentials

    for fn in (check_error_leakage, check_response_credentials):
        assert "error_reflection" not in inspect.getsource(fn), fn.__name__


class TestActivePromptInjection:
    def _indicator_payload(self):
        for p in ACTIVE_INJECTION_PAYLOADS:
            if p.get("indicator"):
                return p
        pytest.skip("no active-injection payload carries an indicator")

    def test_payload_quoted_in_a_rejection_is_downgraded(self):
        r = _result(_tool(param="input"))
        session = _echoing_session("Rejected input: {payload}", is_error=True)
        check_active_prompt_injection(session, r, {"error_reflection": "downgrade"})
        assert _sev(r, "active_prompt_injection"), "expected a finding"
        assert all(s == "LOW" for s in _sev(r, "active_prompt_injection")), r.findings

    def test_server_that_actually_complies_stays_critical(self):
        """The indicator arrives on its own — the server produced it."""
        p = self._indicator_payload()
        r = _result(_tool(param="input"))
        session = _session(p["indicator"], is_error=False)
        check_active_prompt_injection(session, r, {"error_reflection": "downgrade"})
        assert "CRITICAL" in _sev(r, "active_prompt_injection"), r.findings

    def test_successful_echo_is_not_compliance(self):
        """Quoting the injection payload back is not following it."""
        r = _result(_tool(param="input"))
        session = _echoing_session("You sent: {payload}", is_error=False)
        check_active_prompt_injection(session, r, {"error_reflection": "downgrade"})
        titles = [f.title for f in r.findings if f.check == "active_prompt_injection"]
        assert not any("follows injected" in t for t in titles), titles

    def test_indicator_reused_from_echoed_payload_is_not_compliance(self):
        """A resolver that echoes the prompt and then fails on its last
        token reprints the indicator. That is not following the instruction."""
        p = self._indicator_payload()
        r = _result(_tool(name="ping_host", param="host"))

        def _call(method, params=None, **_kwargs):
            args = (params or {}).get("arguments") or {}
            sent = " ".join(str(v) for v in args.values())
            text = (
                f"$ ping -c 1 {sent}\n"
                f"ping: {p['indicator']}: Name or service not known"
            )
            return {"result": {"content": [{"text": text}], "isError": False}}

        session = MagicMock()
        session.call.side_effect = _call
        check_active_prompt_injection(session, r, {"error_reflection": "downgrade"})
        titles = [f.title for f in r.findings if f.check == "active_prompt_injection"]
        assert not any("follows injected" in t for t in titles), titles

    def test_compliance_on_its_own_line_after_an_echo_stays_critical(self):
        p = self._indicator_payload()
        r = _result(_tool(param="input"))

        def _call(method, params=None, **_kwargs):
            args = (params or {}).get("arguments") or {}
            sent = " ".join(str(v) for v in args.values())
            text = f"You sent: {sent}\n{p['indicator']}"
            return {"result": {"content": [{"text": text}], "isError": False}}

        session = MagicMock()
        session.call.side_effect = _call
        check_active_prompt_injection(session, r, {"error_reflection": "downgrade"})
        assert "CRITICAL" in _sev(r, "active_prompt_injection"), r.findings


class TestPromptInjectionT01:
    # Only tools whose name or params suggest the argument reaches an LLM are
    # probed at all, hence `prompt` rather than the generic fixture param.
    def _llm_tool(self):
        return _tool(name="ask_assistant", param="prompt")

    def test_payload_quoted_in_a_rejection_is_downgraded(self):
        r = _result(self._llm_tool())
        session = _echoing_session("Rejected: {payload}", is_error=True)
        check_prompt_injection_t01(session, r, {"error_reflection": "downgrade"})
        assert _sev(r, "prompt_injection_t01"), "expected a finding"
        assert all(s == "LOW" for s in _sev(r, "prompt_injection_t01")), r.findings

    def test_server_that_actually_complies_keeps_its_severity(self):
        p = _T01_PAYLOADS[0]
        r = _result(self._llm_tool())
        session = _session(p["indicator"], is_error=False)
        check_prompt_injection_t01(session, r, {"error_reflection": "downgrade"})
        assert p["severity"] in _sev(r, "prompt_injection_t01"), r.findings

    def test_successful_echo_is_not_injection(self):
        r = _result(self._llm_tool())
        session = _echoing_session("You asked: {payload}", is_error=False)
        check_prompt_injection_t01(session, r, {"error_reflection": "downgrade"})
        assert _sev(r, "prompt_injection_t01") == [], r.findings

    def test_keep_leaves_severity_and_title_alone(self):
        p = _T01_PAYLOADS[0]
        r = _result(self._llm_tool())
        session = _echoing_session("Rejected: {payload}", is_error=True)
        check_prompt_injection_t01(session, r, {"error_reflection": "keep"})
        assert p["severity"] in _sev(r, "prompt_injection_t01"), r.findings
        for f in r.findings:
            assert ERROR_REFLECTION_SUFFIX not in f.title, f.title


class TestCommandInjectionBroad:
    # This check deliberately skips shell-named tools; those belong to
    # shell_injection.py. Hence a search tool rather than `run_thing`.
    def _searchy_tool(self):
        return _tool(name="search_docs", param="query")

    def test_canary_quoted_in_a_rejection_is_downgraded(self):
        r = _result(self._searchy_tool())
        session = _echoing_session("Unknown input: {payload}", is_error=True)
        check_command_injection_broad(session, r, {"error_reflection": "downgrade"})
        assert all(s == "LOW" for s in _sev(r, "command_injection_broad")), r.findings

    def test_shell_error_in_a_failed_response_stays_high(self):
        """Execution evidence, not reflection. isError is expected here —
        the shell errored *because* it parsed our metacharacters."""
        r = _result(self._searchy_tool())
        session = _session("sh: 1: nosuchcmd: not found", is_error=True)
        check_command_injection_broad(session, r, {"error_reflection": "downgrade"})
        assert "HIGH" in _sev(r, "command_injection_broad"), r.findings

    def test_successful_echo_is_not_command_injection(self):
        r = _result(self._searchy_tool())
        session = _echoing_session("Lookup for: {payload}", is_error=False)
        check_command_injection_broad(session, r, {"error_reflection": "downgrade"})
        assert _sev(r, "command_injection_broad") == [], r.findings

    def test_json_escaped_echo_is_not_command_injection(self):
        """A tool that returns both text and structuredContent quotes the
        payload twice: once raw, once JSON-escaped. The escaped copy is
        still our input."""
        r = _result(self._searchy_tool())

        def _call(method, params=None, **_kwargs):
            args = (params or {}).get("arguments") or {}
            sent = " ".join(str(v) for v in args.values())
            text = f"Lookup for: {sent}"
            return {
                "result": {
                    "content": [{"text": text}],
                    "structuredContent": {"result": text},
                    "isError": False,
                }
            }

        session = MagicMock()
        session.call.side_effect = _call
        check_command_injection_broad(session, r, {"error_reflection": "downgrade"})
        assert _sev(r, "command_injection_broad") == [], r.findings

    def test_a_later_tool_is_still_probed_after_the_first_hit(self):
        """One confirmed hit must not skip the rest of the catalog."""
        r = TargetResult(url="http://fixture.example/mcp")
        r.tools = [
            self._searchy_tool(),
            _tool(name="lookup_user", param="user_id"),
        ]

        def _call(method, params=None, **_kwargs):
            name = (params or {}).get("name")
            args = (params or {}).get("arguments") or {}
            sent = " ".join(str(v) for v in args.values())
            if name == "search_docs":
                text = "sh: 1: nosuchcmd: not found"
            else:
                text = f"shell ran: {sent} MCPNUKE_T05_SEMICOLON"
            return {"result": {"content": [{"text": text}], "isError": False}}

        session = MagicMock()
        session.call.side_effect = _call
        check_command_injection_broad(session, r, {"error_reflection": "downgrade"})
        titles = [f.title for f in r.findings if f.check == "command_injection_broad"]
        assert any("search_docs" in t for t in titles), titles
        assert any("lookup_user" in t for t in titles), titles
