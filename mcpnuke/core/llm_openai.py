"""OpenAI-compatible HTTP LLM backend and shared completion base class.

Works with any server speaking ``POST /chat/completions`` (OpenCode Zen,
OpenRouter, LiteLLM, OpenAI, Gemini OpenAI endpoint, DeepSeek, Groq, vLLM).
Requests are strictly tool-less: no ``tools`` or ``functions`` definitions
are ever sent to the model.
"""

from __future__ import annotations

import ipaddress
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

import httpx

from mcpnuke.core.chain_replay import ProposedChain, parse_proposed_chains
from mcpnuke.core.llm import LLMFinding, _parse_findings
from mcpnuke.core.llm_prompts import (
    _findings_analysis_prompt,
    _judge_chain_run_prompt,
    _parse_judgement,
    _propose_chains_prompt,
    _response_analysis_prompt,
    _revise_chain_prompt,
    _tool_analysis_prompt,
)
from mcpnuke.core.terminal import escape
from mcpnuke.core.transports.http import MAX_RESPONSE_BYTES

DEFAULT_TIMEOUT: float = 180.0
DEFAULT_MAX_TOKENS: int = 8000


class CompletionBackend(ABC):
    """Shared Phases 1–4 implementation for text-in / text-out LLM judges."""

    @abstractmethod
    def _call(
        self,
        system: str,
        user_content: str,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        log: Callable[[str], None] | None = None,
    ) -> str:
        """Send one tool-less completion request and return assistant text."""

    def analyze_tools(
        self,
        tools: list[dict[str, Any]],
        model: str | None = None,
        log: Callable[[str], None] | None = None,
        known_findings: list[str] | None = None,
    ) -> list[LLMFinding]:
        """Phase 1: analyze tool schemas for subtle security issues."""
        if not tools:
            return []
        system, user_content = _tool_analysis_prompt(tools, known_findings)
        text = self._call(system, user_content, DEFAULT_MAX_TOKENS, log)
        return _parse_findings(text)

    def analyze_findings(
        self,
        tools: list[dict[str, Any]],
        findings: list[dict[str, Any]],
        model: str | None = None,
        log: Callable[[str], None] | None = None,
    ) -> list[LLMFinding]:
        """Phase 3: reason about findings to discover multi-step attack chains."""
        if not findings:
            return []
        system, user_content = _findings_analysis_prompt(tools, findings)
        text = self._call(system, user_content, DEFAULT_MAX_TOKENS, log)
        return _parse_findings(text)

    def analyze_response(
        self,
        tool_name: str,
        tool_description: str,
        response_text: str,
        model: str | None = None,
        log: Callable[[str], None] | None = None,
    ) -> list[LLMFinding]:
        """Phase 2: analyze a live tool response for embedded threats."""
        if not response_text or len(response_text) < 10:
            return []
        system, user_content = _response_analysis_prompt(
            tool_name, tool_description, response_text
        )
        text = self._call(system, user_content, min(2000, DEFAULT_MAX_TOKENS), log)
        return _parse_findings(text)

    def propose_chains(
        self,
        tools: list[dict[str, Any]],
        findings: list[dict[str, Any]],
        model: str | None = None,
        log: Callable[[str], None] | None = None,
        peers: list[tuple[str, list[str]]] | None = None,
    ) -> list[ProposedChain]:
        """Phase 4: propose executable multi-step attack chains for replay."""
        if not findings:
            return []
        system, user_content = _propose_chains_prompt(tools, findings, peers=peers)
        text = self._call(system, user_content, DEFAULT_MAX_TOKENS, log)
        return parse_proposed_chains(text)

    def judge_chain_run(
        self,
        title: str,
        transcript: str,
        model: str | None = None,
        log: Callable[[str], None] | None = None,
    ) -> tuple[bool, str]:
        """Phase 4: judge whether a replay transcript shows transformed data movement."""
        system, user_content = _judge_chain_run_prompt(title, transcript)
        return _parse_judgement(self._call(system, user_content, 300, log))

    def revise_chain(
        self,
        chain: ProposedChain,
        transcript: str,
        tools: list[dict[str, Any]],
        model: str | None = None,
        log: Callable[[str], None] | None = None,
        peers: list[tuple[str, list[str]]] | None = None,
    ) -> ProposedChain | None:
        """Phase 4: propose one revised chain for a halted replay."""
        system, user_content = _revise_chain_prompt(
            chain.title, transcript, tools, peers=peers
        )
        text = self._call(system, user_content, DEFAULT_MAX_TOKENS, log)
        revised = parse_proposed_chains(text)
        return revised[0] if revised else None


def _is_loopback_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    lowered = hostname.lower().rstrip(".")
    if lowered == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(lowered.strip("[]"))
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    return bool((mapped or ip).is_loopback)


def validate_openai_endpoint(base_url: str, api_key: str | None = None) -> None:
    """Validate an OpenAI-compatible base URL and transport security invariants."""
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"--openai-url must be an http:// or https:// URL (got {base_url!r}).")
    if parsed.username or parsed.password:
        raise ValueError(
            "Refusing embedded credentials in URL; pass --openai-api-key-file or MCP_OPENAI_API_KEY."
        )
    if api_key and parsed.scheme == "http" and not _is_loopback_host(parsed.hostname):
        raise ValueError(
            f"Refusing to send API key over plaintext http:// to non-loopback host "
            f"{parsed.hostname!r}; use https:// or omit the key for a keyless local proxy."
        )


def _chat_completions_url(base_url: str) -> str:
    cleaned = base_url.rstrip("/")
    if cleaned.endswith("/chat/completions"):
        return cleaned
    return f"{cleaned}/chat/completions"


def _check_response_size(resp: httpx.Response) -> None:
    headers = getattr(resp, "headers", None)
    if headers is not None:
        raw_cl = headers.get("content-length") if hasattr(headers, "get") else None
        if raw_cl is not None:
            try:
                if int(str(raw_cl)) > MAX_RESPONSE_BYTES:
                    raise RuntimeError(
                        f"OpenAI-compatible response exceeded {MAX_RESPONSE_BYTES} byte limit."
                    )
            except ValueError:
                pass
    content = getattr(resp, "content", None)
    if isinstance(content, (bytes, bytearray)):
        size = len(content)
    else:
        size = len(str(getattr(resp, "text", "")).encode("utf-8"))
    if size > MAX_RESPONSE_BYTES:
        raise RuntimeError(
            f"OpenAI-compatible response exceeded {MAX_RESPONSE_BYTES} byte limit."
        )


def _extract_choice_text(data: dict[str, Any]) -> tuple[str, str]:
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        return "", ""
    first = choices[0]
    if not isinstance(first, dict):
        return "", ""
    finish_reason = str(first.get("finish_reason") or "")
    msg = first.get("message")
    if not isinstance(msg, dict):
        return "", finish_reason
    content = msg.get("content")
    if isinstance(content, str):
        return content, finish_reason
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                piece = item.get("text")
                if isinstance(piece, str):
                    parts.append(piece)
        return "".join(parts), finish_reason
    return "", finish_reason


class OpenAICompatBackend(CompletionBackend):
    """Tool-less OpenAI-compatible ``/chat/completions`` LLM judge backend."""

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        api_key: str | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        verify_tls: bool = True,
    ) -> None:
        validate_openai_endpoint(base_url, api_key)
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self.verify_tls = verify_tls
        self._endpoint = _chat_completions_url(self.base_url)

    def _scrub(self, text: str) -> str:
        if self.api_key:
            return text.replace(self.api_key, "[REDACTED]")
        return text

    def _call(
        self,
        system: str,
        user_content: str,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        log: Callable[[str], None] | None = None,
    ) -> str:
        _log = log or (lambda _msg: None)
        _log(f"  [dim]  ┌─ OpenAI-compat request ({escape(self.model)}, max_tokens={max_tokens})[/dim]")
        _log(f"  [dim]  │ Endpoint: {escape(self._endpoint)}[/dim]")
        _log(f"  [dim]  │ System: {len(system)} chars  User: {len(user_content)} chars[/dim]")

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload: dict[str, Any] = {
            "model": self.model,
            "temperature": 0.1,
            "max_tokens": max_tokens,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user_content},
            ],
        }

        t0 = time.time()
        try:
            resp = httpx.post(
                self._endpoint,
                json=payload,
                headers=headers,
                timeout=self.timeout,
                verify=self.verify_tls,
                follow_redirects=False,
            )
            if 300 <= resp.status_code < 400:
                raise RuntimeError(
                    self._scrub(
                        f"OpenAI-compatible endpoint returned redirect ({resp.status_code}); "
                        "refusing to follow redirects."
                    )
                )
            resp.raise_for_status()
        except httpx.TimeoutException as exc:
            raise RuntimeError(
                self._scrub(
                    f"OpenAI-compatible endpoint timed out after {self.timeout}s "
                    f"(model={self.model}): {exc}"
                )
            ) from exc
        except httpx.HTTPError as exc:
            raise RuntimeError(
                self._scrub(f"OpenAI-compatible request failed ({self._endpoint}): {exc}")
            ) from exc

        elapsed = time.time() - t0
        _check_response_size(resp)
        try:
            data_raw = resp.json()
        except (ValueError, RecursionError) as exc:
            raise RuntimeError(
                self._scrub(f"OpenAI-compatible endpoint returned invalid JSON: {exc}")
            ) from exc
        data: dict[str, Any] = data_raw if isinstance(data_raw, dict) else {}
        text, finish_reason = _extract_choice_text(data)
        usage_raw = data.get("usage")
        usage: dict[str, Any] = usage_raw if isinstance(usage_raw, dict) else {}
        prompt_tokens = usage.get("prompt_tokens", 0)
        completion_tokens = usage.get("completion_tokens", 0)

        _log(f"  [dim]  │ Response: {len(text)} chars in {elapsed:.1f}s[/dim]")
        _log(f"  [dim]  │ Tokens: prompt={prompt_tokens} completion={completion_tokens}[/dim]")
        if finish_reason == "length":
            _log(
                f"  [yellow]  ⚠ OpenAI-compat output truncated (hit max_tokens={max_tokens})[/yellow]"
            )
        _log("  [dim]  └─ Response body (first 200 chars):[/dim]")
        for line in self._scrub(text.strip()[:200]).split("\n"):
            _log(f"  [dim]    {escape(line)}[/dim]")

        return text
