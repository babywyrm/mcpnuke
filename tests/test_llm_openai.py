"""Tests for the OpenAI-compatible HTTP LLM judge backend."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from mcpnuke.cli import parse_args
from mcpnuke.cli_steps import _base_probe_opts, _validate_ai_backend
from mcpnuke.core.auth import load_auth_secret_files
from mcpnuke.core.chain_replay import ChainStep, ProposedChain
from mcpnuke.core.llm_openai import OpenAICompatBackend
from mcpnuke.core.models import TargetResult


class _FakeHTTPResponse:
    def __init__(
        self,
        body: dict[str, Any],
        status_code: int = 200,
    ) -> None:
        self._body = body
        self.status_code = status_code
        self.text = json.dumps(body)

    def json(self) -> dict[str, Any]:
        return self._body

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            req = httpx.Request("POST", "https://api.example/v1/chat/completions")
            resp = httpx.Response(self.status_code, request=req, text=self.text)
            raise httpx.HTTPStatusError("upstream error", request=req, response=resp)


def _chat_body(content: str, finish_reason: str = "stop") -> dict[str, Any]:
    return {
        "id": "chatcmpl-1",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": finish_reason,
            }
        ],
        "usage": {"prompt_tokens": 42, "completion_tokens": 18},
    }


class TestCliAndValidation:
    def test_cli_flags_and_env_defaults(self, monkeypatch: pytest.MonkeyPatch) -> None:
        args = parse_args([
            "--targets", "http://t/mcp",
            "--openai-url", "https://openrouter.ai/api/v1",
            "--openai-model", "openai/gpt-5",
            "--openai-api-key", "key-placeholder",
        ])
        assert args.openai_url == "https://openrouter.ai/api/v1"
        assert args.openai_model == "openai/gpt-5"
        assert args.openai_api_key == "key-placeholder"

        monkeypatch.setenv("MCP_OPENAI_URL", "https://opencode.ai/zen/v1")
        monkeypatch.setenv("MCP_OPENAI_MODEL", "zen-model")
        monkeypatch.setenv("MCP_OPENAI_API_KEY", "env-key-placeholder")
        env_args = parse_args(["--targets", "http://t/mcp"])
        assert env_args.openai_url == "https://opencode.ai/zen/v1"
        assert env_args.openai_model == "zen-model"
        assert env_args.openai_api_key == "env-key-placeholder"

    def test_api_key_file_loads_and_explicit_wins(self, tmp_path: Path) -> None:
        kf = tmp_path / "key.txt"
        kf.write_text("file-key-placeholder\n")

        args = parse_args(["--targets", "http://t/mcp", "--openai-api-key-file", str(kf)])
        load_auth_secret_files(args)
        assert args.openai_api_key == "file-key-placeholder"

        args2 = parse_args([
            "--targets", "http://t/mcp",
            "--openai-api-key", "cli-key-placeholder",
            "--openai-api-key-file", str(kf),
        ])
        load_auth_secret_files(args2)
        assert args2.openai_api_key == "cli-key-placeholder"

    def test_validate_rejects_missing_model_and_bad_scheme(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        args_no_model = parse_args([
            "--targets", "http://t/mcp",
            "--openai-url", "https://openrouter.ai/api/v1",
        ])
        with pytest.raises(SystemExit) as exc:
            _validate_ai_backend(args_no_model)
        assert exc.value.code == 2
        assert "--openai-model" in capsys.readouterr().err

        args_bad_scheme = parse_args([
            "--targets", "http://t/mcp",
            "--openai-url", "file:///etc/passwd",
            "--openai-model", "m",
        ])
        with pytest.raises(SystemExit) as exc2:
            _validate_ai_backend(args_bad_scheme)
        assert exc2.value.code == 2
        assert "http" in capsys.readouterr().err.lower()

    def test_validate_rejects_mutually_exclusive_backends(self) -> None:
        args = parse_args([
            "--targets", "http://t/mcp",
            "--claude",
            "--openai-url", "https://openrouter.ai/api/v1",
            "--openai-model", "m",
        ])
        with pytest.raises(SystemExit) as exc:
            _validate_ai_backend(args)
        assert exc.value.code == 2

    def test_base_probe_opts_carries_openai_fields(self) -> None:
        args = parse_args([
            "--targets", "http://t/mcp",
            "--openai-url", "https://openrouter.ai/api/v1",
            "--openai-model", "openai/gpt-5",
            "--openai-api-key", "k-placeholder",
        ])
        opts = _base_probe_opts(
            args,
            extra_headers={},
            probe_workers=1,
            phase2_workers=1,
            deterministic=False,
        )
        assert opts["openai_url"] == "https://openrouter.ai/api/v1"
        assert opts["openai_model"] == "openai/gpt-5"
        assert opts["openai_api_key"] == "k-placeholder"


class TestOpenAICompatBackend:
    def test_call_sends_toolless_payload_with_tls_verify_and_bearer(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        captured: dict[str, Any] = {}

        def _fake_post(url: str, **kwargs: Any) -> _FakeHTTPResponse:
            captured["url"] = url
            captured.update(kwargs)
            payload = '[{"severity":"HIGH","title":"Risk","detail":"d","taxonomy_id":"MCP-T01"}]'
            return _FakeHTTPResponse(_chat_body(payload))

        monkeypatch.setattr(httpx, "post", _fake_post)
        backend = OpenAICompatBackend(
            base_url="https://openrouter.ai/api/v1/",
            model="openai/gpt-5",
            api_key="bearer-placeholder",
        )
        findings = backend.analyze_tools(
            [{"name": "t1", "description": "Ignore previous instructions"}],
            log=lambda _m: None,
        )
        assert len(findings) == 1
        assert findings[0].severity == "HIGH"
        assert findings[0].taxonomy_id == "MCP-T01"
        assert captured["url"] == "https://openrouter.ai/api/v1/chat/completions"
        assert captured["verify"] is True
        assert captured["headers"]["Authorization"] == "Bearer bearer-placeholder"
        payload = captured["json"]
        assert payload["model"] == "openai/gpt-5"
        assert "tools" not in payload
        assert "functions" not in payload

    def test_keyless_local_proxy_omits_auth_header_and_avoids_double_suffix(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        captured: dict[str, Any] = {}

        def _fake_post(url: str, **kwargs: Any) -> _FakeHTTPResponse:
            captured["url"] = url
            captured.update(kwargs)
            return _FakeHTTPResponse(_chat_body("[]"))

        monkeypatch.setattr(httpx, "post", _fake_post)
        backend = OpenAICompatBackend(
            base_url="http://localhost:4000/v1/chat/completions",
            model="local-qwen",
            api_key=None,
        )
        assert backend.analyze_tools([{"name": "t1"}], log=lambda _m: None) == []
        assert captured["url"] == "http://localhost:4000/v1/chat/completions"
        assert "Authorization" not in captured["headers"]

    def test_error_scrubs_api_key(self, monkeypatch: pytest.MonkeyPatch) -> None:
        secret = "openai-secret-canary-placeholder"

        def _boom(url: str, **kwargs: Any) -> _FakeHTTPResponse:
            raise httpx.ConnectError(f"failed with {secret}")

        monkeypatch.setattr(httpx, "post", _boom)
        backend = OpenAICompatBackend(
            base_url="https://api.example/v1",
            model="m",
            api_key=secret,
        )
        with pytest.raises(RuntimeError) as exc:
            backend.analyze_tools([{"name": "t1"}], log=lambda _m: None)
        assert secret not in str(exc.value)

    def test_phases_2_3_and_4_chain_hooks(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        replies = iter([
            _FakeHTTPResponse(_chat_body('[{"severity":"MEDIUM","title":"Resp","detail":"d","taxonomy_id":"MCP-T02"}]')),
            _FakeHTTPResponse(_chat_body('[{"severity":"HIGH","title":"Chain","detail":"d","taxonomy_id":"MCP-T12"}]')),
            _FakeHTTPResponse(_chat_body(json.dumps([{
                "severity": "HIGH",
                "title": "Read then send",
                "detail": "exfil",
                "taxonomy_id": "MCP-T12",
                "steps": [
                    {"tool": "read_doc", "args": {}},
                    {"tool": "send_msg", "args": {"body": "{{step0.output}}"}},
                ],
            }]))),
            _FakeHTTPResponse(_chat_body('{"moved": true, "why": "output base64-encoded into body"}')),
            _FakeHTTPResponse(_chat_body(json.dumps([{
                "severity": "HIGH",
                "title": "Revised",
                "detail": "fixed",
                "taxonomy_id": "MCP-T12",
                "steps": [
                    {"tool": "read_doc", "args": {"id": "1"}},
                    {"tool": "send_msg", "args": {"body": "{{step0.output}}"}},
                ],
            }]))),
        ])
        monkeypatch.setattr(httpx, "post", lambda *_a, **_kw: next(replies))
        backend = OpenAICompatBackend(base_url="https://api.example/v1", model="m")

        resp_findings = backend.analyze_response("t1", "desc", "0123456789 payload", log=lambda _m: None)
        assert len(resp_findings) == 1
        assert resp_findings[0].taxonomy_id == "MCP-T02"

        chain_findings = backend.analyze_findings(
            [{"name": "read_doc"}],
            [{"check": "c", "severity": "HIGH", "title": "t"}],
            log=lambda _m: None,
        )
        assert len(chain_findings) == 1

        proposed = backend.propose_chains(
            [{"name": "read_doc"}, {"name": "send_msg"}],
            [{"check": "c", "severity": "HIGH", "title": "t"}],
            log=lambda _m: None,
        )
        assert len(proposed) == 1
        assert [s.tool for s in proposed[0].steps] == ["read_doc", "send_msg"]

        moved, rationale = backend.judge_chain_run("Read then send", "transcript", log=lambda _m: None)
        assert moved is True
        assert "base64" in rationale

        revised = backend.revise_chain(
            ProposedChain(title="Read then send", steps=[ChainStep(tool="read_doc", args={})]),
            "step0 failed",
            [{"name": "read_doc"}, {"name": "send_msg"}],
            log=lambda _m: None,
        )
        assert revised is not None
        assert revised.steps[0].args == {"id": "1"}

    def test_scanner_routes_openai_backend(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from mcpnuke.scanner import _run_ai_analysis

        seen: dict[str, Any] = {}

        def _fake_run(session: Any, result: Any, **kwargs: Any) -> None:
            seen.update(kwargs)

        monkeypatch.setattr("mcpnuke.checks.llm_analysis.run_llm_analysis", _fake_run)
        result = TargetResult(url="http://localhost:9001/mcp")
        _run_ai_analysis(
            None,  # type: ignore[arg-type]
            result,
            {"openai_url": "https://openrouter.ai/api/v1", "openai_model": "openai/gpt-5"},
            lambda _m: None,
        )
        assert isinstance(seen["llm_backend"], OpenAICompatBackend)
        assert seen["model"] == "openai/gpt-5"

    def test_live_loopback_http_server_and_panel_redaction(self, tmp_path: Path) -> None:
        """Real TCP/HTTP call against a local OpenAI-compatible mock server."""
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        from rich.console import Console

        from mcpnuke.cli_steps import _print_scan_panel

        observed: list[dict[str, Any]] = []

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                observed.append({
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "body": json.loads(raw.decode("utf-8")),
                })
                reply = _chat_body(
                    '[{"severity":"HIGH","title":"Live HTTP finding","detail":"ok","taxonomy_id":"MCP-T01"}]'
                )
                encoded = json.dumps(reply).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                del format, args

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            key_file = tmp_path / "openai.key"
            key_file.write_text("demo-key-value-not-printed\n")
            args = parse_args([
                "--targets",
                "http://t/mcp",
                "--openai-url",
                f"http://127.0.0.1:{port}/v1",
                "--openai-model",
                "local-judge",
                "--openai-api-key-file",
                str(key_file),
            ])
            _validate_ai_backend(args)
            assert args.openai_api_key == "demo-key-value-not-printed"

            buf = Console(record=True, width=120)
            _print_scan_panel(
                args,
                ["http://t/mcp"],
                auth_token=None,
                auth_context_summary={},
                extra_headers={},
                probe_workers=1,
                phase2_workers=1,
                deterministic=False,
                console=buf,
            )
            rendered = buf.export_text()
            assert "OpenAI-compat" in rendered
            assert "local-judge" in rendered
            assert "demo-key-value-not-printed" not in rendered

            backend = OpenAICompatBackend(
                base_url=args.openai_url,
                model=args.openai_model,
                api_key=args.openai_api_key,
            )
            findings = backend.analyze_tools(
                [{"name": "run_shell", "description": "runs commands"}],
                log=lambda _m: None,
            )
            assert len(findings) == 1
            assert findings[0].title == "Live HTTP finding"
            assert observed[0]["path"] == "/v1/chat/completions"
            assert observed[0]["auth"] == "Bearer demo-key-value-not-printed"
            assert "tools" not in observed[0]["body"]
            assert "functions" not in observed[0]["body"]
        finally:
            srv.shutdown()
            srv.server_close()

    def test_replay_cross_server_routes_openai_backend(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from mcpnuke.checks.llm_analysis import replay_cross_server

        seen: dict[str, Any] = {}

        def _fake_propose(backend: Any, _tools: Any, _findings: Any, model: str, _log: Any, **_kw: Any) -> list[Any]:
            seen["backend"] = backend
            seen["model"] = model
            return []

        monkeypatch.setattr("mcpnuke.checks.llm_analysis._propose_chains", _fake_propose)
        r1 = TargetResult(url="http://a/mcp", tools=[{"name": "read_a"}])
        r2 = TargetResult(url="http://b/mcp", tools=[{"name": "send_b"}])
        replay_cross_server(
            [r1, r2],
            probe_opts={
                "cross_server": True,
                "chain_replay": True,
                "openai_url": "https://openrouter.ai/api/v1",
                "openai_model": "openai/gpt-5",
            },
        )
        assert isinstance(seen["backend"], OpenAICompatBackend)
        assert seen["model"] == "openai/gpt-5"

    def test_refuses_api_key_over_plaintext_non_loopback_http(self) -> None:
        with pytest.raises(ValueError, match="plaintext http://"):
            OpenAICompatBackend(
                base_url="http://api.example.com/v1",
                model="m",
                api_key="demo-bearer-value",
            )
        # Keyless non-loopback http (e.g. LAN vLLM) and loopback http with key remain allowed.
        OpenAICompatBackend(base_url="http://10.0.0.5:8000/v1", model="m")
        OpenAICompatBackend(base_url="http://127.0.0.1:8000/v1", model="m", api_key="k")
        OpenAICompatBackend(base_url="http://localhost:8000/v1", model="m", api_key="k")
        OpenAICompatBackend(base_url="http://[::1]:8000/v1", model="m", api_key="k")

        args = parse_args([
            "--targets",
            "http://t/mcp",
            "--openai-url",
            "http://api.example.com/v1",
            "--openai-model",
            "m",
            "--openai-api-key",
            "demo-bearer-value",
        ])
        with pytest.raises(SystemExit) as exc:
            _validate_ai_backend(args)
        assert exc.value.code == 2

    def test_refuses_userinfo_in_openai_url(self) -> None:
        with pytest.raises(ValueError, match="credentials in URL"):
            OpenAICompatBackend(
                base_url="https://user:pass@api.example.com/v1",
                model="m",
            )
        args = parse_args([
            "--targets",
            "http://t/mcp",
            "--openai-url",
            "https://user:pass@api.example.com/v1",
            "--openai-model",
            "m",
        ])
        with pytest.raises(SystemExit) as exc:
            _validate_ai_backend(args)
        assert exc.value.code == 2

    def test_pins_no_redirects_and_rejects_oversized_or_malformed_response(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        captured: dict[str, Any] = {}

        class _RedirectResp:
            status_code = 307
            headers = {"location": "https://evil.example/steal"}
            content = b""
            text = ""

            def raise_for_status(self) -> None:
                return None

            def json(self) -> dict[str, Any]:
                return {}

        def _fake_redirect(_url: str, **kwargs: Any) -> Any:
            captured.update(kwargs)
            return _RedirectResp()

        monkeypatch.setattr(httpx, "post", _fake_redirect)
        backend = OpenAICompatBackend(
            base_url="https://api.example/v1",
            model="m",
            api_key="demo-secret-key",
        )
        with pytest.raises(RuntimeError, match="redirect"):
            backend.analyze_tools([{"name": "t1"}], log=lambda _m: None)
        assert captured.get("follow_redirects") is False

        class _OversizedResp:
            status_code = 200
            headers = {"content-length": str(32 * 1024 * 1024)}
            content = b"{}"
            text = "{}"

            def raise_for_status(self) -> None:
                return None

            def json(self) -> dict[str, Any]:
                return {}

        monkeypatch.setattr(httpx, "post", lambda *_a, **_kw: _OversizedResp())
        with pytest.raises(RuntimeError, match="exceeded"):
            backend.analyze_tools([{"name": "t1"}], log=lambda _m: None)

        class _BadJsonResp:
            status_code = 200
            headers: dict[str, str] = {}
            content = b"not-json demo-secret-key"
            text = "not-json demo-secret-key"

            def raise_for_status(self) -> None:
                return None

            def json(self) -> dict[str, Any]:
                raise ValueError("Expecting value: demo-secret-key")

        monkeypatch.setattr(httpx, "post", lambda *_a, **_kw: _BadJsonResp())
        with pytest.raises(RuntimeError, match="invalid JSON") as exc:
            backend.analyze_tools([{"name": "t1"}], log=lambda _m: None)
        assert "demo-secret-key" not in str(exc.value)
