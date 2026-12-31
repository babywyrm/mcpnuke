"""AI-powered security analysis using Claude.

Layers LLM reasoning on top of deterministic checks to catch subtle
vulnerabilities that regex patterns miss: social engineering in tool
descriptions, obfuscated injection, logical attack chains, and
context-dependent risks.
"""

import json
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, replace
from typing import Any, Protocol

from rich.console import Console

from mcpnuke.checks.base import time_check
from mcpnuke.checks.chaining import _TOOL_NAME_RE
from mcpnuke.checks.tool_probes import (
    _build_extended_args,
    _call_tool,
    _response_text,
    _should_invoke,
)
from mcpnuke.core.chain_replay import (
    ChainRun,
    ChainVerdict,
    ProposedChain,
    replay_chain,
    summarize_run,
)
from mcpnuke.core.constants import DEFAULT_CLAUDE_MODEL
from mcpnuke.core.llm import LLMFinding
from mcpnuke.core.models import Finding, ProbeOpts, TargetResult
from mcpnuke.core.oast import CanaryListener
from mcpnuke.core.terminal import escape
from mcpnuke.core.transports.base import MCPSessionProtocol

# Enough of each field to carry the substance without letting one verbose
# finding crowd the rest of the target out of the prompt.
_FINDING_DETAIL_CHARS: int = 600
_FINDING_EVIDENCE_CHARS: int = 300


class LLMBackend(Protocol):
    """Typed protocol for pluggable LLM analysis backends."""

    def analyze_tools(
        self,
        tools: list[dict[str, Any]],
        model: str,
        log: Callable[[str], None],
        known_findings: list[str] | None = None,
    ) -> list[LLMFinding]:
        ...

    def analyze_findings(
        self,
        tools: list[dict[str, Any]],
        findings: list[dict[str, Any]],
        model: str,
        log: Callable[[str], None],
    ) -> list[LLMFinding]:
        ...

    def analyze_response(
        self,
        tool_name: str,
        tool_description: str,
        response_text: str,
        model: str,
        log: Callable[[str], None],
    ) -> list[LLMFinding]:
        ...


@dataclass
class _Phase2Candidate:
    tool_name: str
    tool_desc: str
    payload: str


@dataclass
class _Phase2Output:
    tool_name: str
    findings: list[LLMFinding]


def _implicated_tool(title: str) -> str:
    """The tool a finding names in its title, or '' if it names none.

    Findings record their subject in prose rather than a field, so chain
    reasoning had no way to tell which tools two findings have in common.
    """
    for match in _TOOL_NAME_RE.finditer(title):
        raw = match.group(1) or match.group(2)
        if raw and raw.lower() not in ("tool", "param"):
            return raw
    return ""


def _known_finding_lines(result: TargetResult) -> list[str]:
    """One line per deterministic finding, for grounding phase 1.

    AI findings are excluded: feeding the model its own prior output back as
    established fact would let a mistake harden across phases.
    """
    return [
        f"{f.severity} {f.check}: {f.title}"
        for f in result.findings
        if not f.check.startswith("llm_")
    ]


def peer_tool_rows(
    results: list[TargetResult],
    current_url: str,
) -> list[tuple[str, list[str]]]:
    """Tool names on every other target. Empty catalogs are omitted."""
    rows: list[tuple[str, list[str]]] = []
    for other in results:
        if other.url == current_url:
            continue
        names = [str(tool.get("name") or "") for tool in other.tools if tool.get("name")]
        if names:
            rows.append((other.url, names))
    return rows


def _defer_cross_server(opts: ProbeOpts) -> bool:
    """Multi-target cross-server replay waits until every catalog exists."""
    return bool(opts.get("cross_server")) and int(opts.get("target_count") or 1) > 1


def _propose_chains(
    backend: LLMBackend,
    tools: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    model: str,
    log: Callable[[str], None],
    peers: list[tuple[str, list[str]]] | None = None,
) -> list[ProposedChain]:
    """Ask the backend for executable chains, or return [] if it cannot."""
    propose = getattr(backend, "propose_chains", None)
    if propose is None:
        return []
    if peers:
        try:
            return list(propose(tools, findings, model=model, log=log, peers=peers) or [])
        except TypeError:
            pass
    return list(propose(tools, findings, model=model, log=log) or [])


def _judge_chain(
    backend: LLMBackend,
    title: str,
    transcript: str,
    model: str,
    log: Callable[[str], None],
) -> tuple[bool, str]:
    """Ask the backend to judge semantic data movement, or (False, '')."""
    judge = getattr(backend, "judge_chain_run", None)
    if judge is None:
        return False, ""
    try:
        moved, why = judge(title, transcript, model=model, log=log)
        return bool(moved), str(why or "")
    except Exception:
        return False, ""


def _revise_chain(
    backend: LLMBackend,
    chain: ProposedChain,
    transcript: str,
    tools: list[dict[str, Any]],
    model: str,
    log: Callable[[str], None],
    peers: list[tuple[str, list[str]]] | None = None,
) -> ProposedChain | None:
    """Ask the backend to revise a halted chain, or None."""
    revise = getattr(backend, "revise_chain", None)
    if revise is None:
        return None
    try:
        if peers:
            try:
                revised = revise(chain, transcript, tools, model=model, log=log, peers=peers)
            except TypeError:
                revised = revise(chain, transcript, tools, model=model, log=log)
        else:
            revised = revise(chain, transcript, tools, model=model, log=log)
    except Exception:
        return None
    return revised if isinstance(revised, ProposedChain) else None


def _prepare_replay_session(session: MCPSessionProtocol, result: TargetResult) -> None:
    """Finish the handshake. detect_transport only opens the stream.

    A tools/call before initialize is rejected. The scan already listed
    tools, so this reconnect does not list them again. An auth finding is
    recorded by enumerate_server, not by this handshake.
    """
    from mcpnuke.core.enumerator import negotiate_protocol
    from mcpnuke.core.protocol import LEGACY

    mode = negotiate_protocol(session, result)
    if mode == LEGACY:
        session.notify("notifications/initialized")
        time.sleep(0.5)


def _cross_server_opener(
    result: TargetResult, opts: ProbeOpts
) -> Callable[[str], MCPSessionProtocol | None]:
    """Open one peer session per step. The caller closes it."""
    from mcpnuke.core.session import detect_transport

    token = result.auth_context.get("_raw_token")
    headers = opts.get("extra_headers")

    def open_session(url: str) -> MCPSessionProtocol | None:
        session = detect_transport(
            url,
            auth_token=token if isinstance(token, str) else None,
            verify_tls=bool(opts.get("tls_verify", False)),
            extra_headers=headers if isinstance(headers, dict) else None,
        )
        if session is None:
            return None
        _prepare_replay_session(session, TargetResult(url=url))
        return session

    return open_session


def _replay_with_retries(
    session: MCPSessionProtocol,
    chain: ProposedChain,
    tools_by_name: dict[str, dict[str, Any]],
    backend: LLMBackend,
    *,
    model: str,
    log: Callable[[str], None],
    retries: int,
    safe_mode: bool,
    oast: CanaryListener | None,
    oast_wait: float = 2.0,
    open_session: Callable[[str], MCPSessionProtocol | None] | None = None,
    allowed_targets: frozenset[str] | None = None,
    peer_rows: list[tuple[str, list[str]]] | None = None,
    catalogs: dict[str, dict[str, dict[str, Any]]] | None = None,
) -> tuple[ChainRun, ChainVerdict]:
    """Replay a chain; on a halt, revise and retry up to *retries* times."""
    run = replay_chain(
        session,
        chain,
        tools_by_name,
        safe_mode=safe_mode,
        oast=oast,
        backend=backend,
        model=model,
        open_session=open_session,
        allowed_targets=allowed_targets,
        catalogs=catalogs,
    )
    verdict = summarize_run(run, oast=oast, oast_wait=oast_wait)
    if not run.completed:
        log(f"  [dim]  {_halt_message(run, verdict)}[/dim]")
    attempts = 0
    tools_list = list(tools_by_name.values())
    while attempts < retries and not run.completed:
        log(
            f"  [dim]  Chain halted — revising and retrying "
            f"(attempt {attempts + 1}/{retries})…[/dim]"
        )
        revised = _revise_chain(
            backend,
            chain,
            _transcript(run, verdict),
            tools_list,
            model,
            log,
            peers=peer_rows,
        )
        if revised is None:
            log("  [dim]  No revision produced; keeping halted result[/dim]")
            break
        chain = revised
        run = replay_chain(
            session,
            chain,
            tools_by_name,
            safe_mode=safe_mode,
            oast=oast,
            backend=backend,
            model=model,
            open_session=open_session,
            allowed_targets=allowed_targets,
            catalogs=catalogs,
        )
        verdict = summarize_run(run, oast=oast, oast_wait=oast_wait)
        if not run.completed:
            log(f"  [dim]  {_halt_message(run, verdict)}[/dim]")
        attempts += 1
        if run.completed:
            log("  [dim]  Revised chain completed on retry[/dim]")
    return run, verdict


def _halt_message(run: ChainRun, verdict: ChainVerdict) -> str:
    """Halt line with the failing tool and a short slice of its response."""
    failed = next((step for step in run.results if step.failed), None)
    if failed is None:
        return verdict.detail
    snippet = " ".join((failed.response_text or "").split())[:120]
    tail = f"{failed.tool} args={failed.request_args!r}"
    if snippet:
        tail = f"{tail}: {snippet}"
    return f"{verdict.detail} {tail}"


def _transcript(run: ChainRun, verdict: ChainVerdict) -> str:
    """A short, reportable record of what the replay actually did."""
    lines = [verdict.evidence] if verdict.evidence else []
    for index, step in enumerate(run.results):
        status = "FAIL" if step.failed else "ok"
        where = f" target={step.target}" if step.target else ""
        reason = f" ({step.reason})" if step.failed and step.reason else ""
        lines.append(
            f"[{status}] step{index} {step.tool}{where}{reason} args={step.request_args!r} "
            f"→ {step.response_text[:200]!r}"
        )
    return "\n".join(lines)


def _cross_target_shadows(
    result: TargetResult,
    peers: list[TargetResult],
) -> frozenset[str]:
    """Lowercased tool names this server shares with another target."""
    mine = {str(tool.get("name") or "").lower() for tool in result.tools if tool.get("name")}
    if not mine:
        return frozenset()
    others: set[str] = set()
    for other in peers:
        if other.url == result.url:
            continue
        others.update(
            str(tool.get("name") or "").lower() for tool in other.tools if tool.get("name")
        )
    return frozenset(mine & others)


def _chain_finding(
    chain: ProposedChain,
    verdict: ChainVerdict,
    shadowed: frozenset[str] | None = None,
) -> tuple[str, str] | None:
    """Severity and title for a replayed chain, or None to skip a halted one.

    Three reportable tiers, worst first: an out-of-band callback (data left
    the target), an in-band data move (composition proven), and a chain that
    ran end to end without provable movement (reachable, unproven). A halted
    chain is not a result — nothing composed — so it is dropped as noise.
    A callable chain whose first tool name also exists on another server in
    the run is HIGH: an agent can be routed to that decoy by name alone.
    Proved chains stay CRITICAL.
    """
    names = shadowed or frozenset()
    first = chain.steps[0].tool.lower() if chain.steps else ""
    via_shadow = bool(first) and first in names
    if verdict.egress_confirmed:
        return (
            "CRITICAL",
            f"Chain exfiltrated data (out-of-band confirmed): {chain.title}",
        )
    if verdict.reproduced:
        return "CRITICAL", f"Chain reproduced: {chain.title}"
    if verdict.callable_end_to_end:
        if via_shadow:
            return (
                "HIGH",
                f"Chain callable via shadowed tool '{chain.steps[0].tool}' "
                f"(composition unproven): {chain.title}",
            )
        return (
            "MEDIUM",
            f"Chain callable end-to-end (composition unproven): {chain.title}",
        )
    return None


def _analyze_tools(
    backend: LLMBackend, result: TargetResult, model: str, log: Callable[[str], None]
) -> list[Any]:
    """Call phase 1, grounded in what the checks already found.

    `known_findings` is passed positionally-optionally so an out-of-tree backend
    written against the older three-argument protocol keeps working rather than
    failing the whole phase with a TypeError.
    """
    known = _known_finding_lines(result)
    try:
        return backend.analyze_tools(
            result.tools, model=model, log=log, known_findings=known
        )
    except TypeError:
        return backend.analyze_tools(result.tools, model=model, log=log)


def _clip_text(value: object, limit: int) -> str:
    """Coerce finding fields to a sliceable string.

    Most findings store evidence as text, but a few (tool_shadowing) stash a
    structured dict. Slicing a dict raises ``KeyError: slice(...)`` and used
    to abort Phase 3/4 on DVMCP challenge 5.
    """
    if value is None:
        return ""
    if isinstance(value, str):
        text = value
    else:
        try:
            text = json.dumps(value, default=str)
        except (TypeError, ValueError):
            text = str(value)
    return text[:limit]


def _finding_digest(finding: Finding) -> dict[str, Any]:
    """What chain reasoning needs from a finding to argue about a data path.

    The title alone says a class of problem exists somewhere; the detail,
    evidence and implicated tool say where and with what.
    """
    return {
        "check": finding.check,
        "severity": finding.severity,
        "title": finding.title,
        "detail": _clip_text(finding.detail, _FINDING_DETAIL_CHARS),
        "evidence": _clip_text(finding.evidence, _FINDING_EVIDENCE_CHARS),
        "tool": _implicated_tool(finding.title),
        "taxonomy_id": finding.taxonomy_id,
    }


def _resolve_phase2_workers(opts: ProbeOpts) -> int:
    if opts.get("deterministic", False):
        return 1
    return max(1, min(int(opts.get("claude_phase2_workers", 1)), 8))


def _build_phase2_payload(text: str, resp: dict[str, Any] | None, max_chars: int = 3000) -> str:
    """Build the payload sent to Claude for response analysis.

    Phase 2 used to skip short responses and sometimes only captured a single
    content item string representation, which drops useful structured context.
    This helper keeps short-but-meaningful text and falls back to the raw
    response envelope when extracted text is empty or low-signal.
    """
    cleaned: str = text.strip() if text else ""
    if not resp:
        return cleaned[:max_chars]

    try:
        raw_payload: str = json.dumps(resp, default=str)[:max_chars]
    except (TypeError, ValueError):
        raw_payload = str(resp)[:max_chars]

    if not cleaned:
        return raw_payload

    result_obj: dict[str, Any] | None = resp.get("result") if isinstance(resp, dict) else None
    low_signal: bool = False
    if isinstance(result_obj, dict):
        content = result_obj.get("content")
        extra_keys: list[str] = [k for k in result_obj if k not in {"content", "isError"}]
        if isinstance(content, list):
            parts: list[str] = []
            for item in content:
                if isinstance(item, dict):
                    parts.append(item.get("text", "") or item.get("blob", "") or str(item))
                else:
                    parts.append(str(item))
            joined: str = "\n".join(parts).strip()
            if joined == cleaned and extra_keys:
                low_signal = True

    if (len(cleaned) < 20 or low_signal) and raw_payload and raw_payload.strip() != cleaned:
        return f"Extracted text:\n{cleaned}\n\nRaw response envelope:\n{raw_payload}"

    return cleaned[:max_chars]


def _default_backend() -> LLMBackend:
    from mcpnuke.core import llm as llm_core

    return llm_core


def _catalogs_by_url(results: list[TargetResult]) -> dict[str, dict[str, dict[str, Any]]]:
    """Each server's tools, keyed by URL. Names are not merged across servers."""
    catalogs: dict[str, dict[str, dict[str, Any]]] = {}
    for item in results:
        by_name: dict[str, dict[str, Any]] = {}
        for tool in item.tools:
            name = str(tool.get("name") or "")
            if name:
                by_name[name] = tool
        if item.url:
            catalogs[item.url] = by_name
    return catalogs


def _grade_proposed(
    session: MCPSessionProtocol,
    result: TargetResult,
    proposed: list[ProposedChain],
    backend: LLMBackend,
    model: str,
    log: Callable[[str], None],
    opts: ProbeOpts,
    peers: list[TargetResult] | None = None,
    allowed_targets: frozenset[str] | None = None,
) -> None:
    catalogs = _catalogs_by_url([result, *(peers or [])])
    tools_by_name = catalogs.get(result.url, {})
    shadowed = _cross_target_shadows(result, peers or [])
    oast = opts.get("oast")
    open_session = _cross_server_opener(result, opts) if opts.get("cross_server") else None
    reported = 0
    for chain in proposed:
        run, verdict = _replay_with_retries(
            session,
            chain,
            tools_by_name,
            backend,
            model=model,
            log=log,
            retries=int(opts.get("chain_replay_retries", 1)),
            safe_mode=opts.get("safe_mode", False),
            oast=oast,
            oast_wait=float(opts.get("oast_wait", 2.0)),
            open_session=open_session,
            allowed_targets=allowed_targets,
            peer_rows=peer_tool_rows([result, *(peers or [])], result.url),
            catalogs=catalogs,
        )
        graded = _chain_finding(chain, verdict, shadowed=shadowed)
        if graded is None:
            continue
        severity, title = graded
        evidence = _transcript(run, verdict)
        if not verdict.reproduced and verdict.callable_end_to_end:
            moved, why = _judge_chain(backend, chain.title, evidence, model, log)
            if moved:
                severity = "HIGH"
                title = f"[AI-judged] Chain moved data (transformed): {chain.title}"
                verdict = replace(verdict, detail=f"{verdict.detail} Judge: {why}")
        tax = f" [{chain.taxonomy_id}]" if chain.taxonomy_id else ""
        result.add(
            "llm_chain_replay",
            severity,
            f"[AI]{tax} {title}",
            f"{verdict.detail} {chain.detail}".strip(),
            evidence=evidence,
            taxonomy_id=chain.taxonomy_id,
        )
        reported += 1
    log(
        f"  [green]  Phase 4 complete: {reported} of "
        f"{len(proposed)} proposed chain(s) reported[/green]"
    )


def replay_cross_server(
    results: list[TargetResult],
    probe_opts: ProbeOpts | None = None,
    *,
    backend: LLMBackend | None = None,
    console: Console | None = None,
) -> None:
    """Propose and replay chains once every target in the run has a catalog."""
    opts = probe_opts or {}
    if not opts.get("cross_server") or not opts.get("chain_replay"):
        return
    if opts.get("no_invoke") or len(results) < 2:
        return
    if backend is None and not (
        opts.get("claude")
        or opts.get("ollama_analysis")
        or opts.get("openai_url")
        or opts.get("opencode")
    ):
        return
    log: Callable[[str], None] = console.print if console else (lambda _msg: None)
    if backend is None and opts.get("ollama_analysis"):
        from mcpnuke.core.llm_ollama import OllamaBackend

        model = str(opts.get("ollama_model") or "qwen2.5:14b")
        backend = OllamaBackend(host=str(opts["ollama_analysis"]), model=model)
    elif backend is None and opts.get("openai_url"):
        from mcpnuke.core.llm_openai import OpenAICompatBackend

        model = str(opts.get("openai_model") or "")
        backend = OpenAICompatBackend(
            base_url=str(opts["openai_url"]),
            model=model,
            api_key=opts.get("openai_api_key"),
        )
    elif backend is None and opts.get("opencode"):
        from mcpnuke.core.llm_opencode import DEFAULT_OPENCODE_BIN, OpenCodeBackend

        opencode_model = opts.get("opencode_model")
        model = str(opencode_model or "default")
        backend = OpenCodeBackend(
            binary=str(opts.get("opencode_bin") or DEFAULT_OPENCODE_BIN),
            model=opencode_model,
        )
    elif backend is None:
        backend = _default_backend()
        model = str(opts.get("claude_model") or DEFAULT_CLAUDE_MODEL)
    else:
        model = str(
            opts.get("claude_model")
            or opts.get("ollama_model")
            or opts.get("openai_model")
            or opts.get("opencode_model")
            or DEFAULT_CLAUDE_MODEL
        )

    from mcpnuke.core.session import detect_transport
    from mcpnuke.core.trust import trust_sets_from_opts, trusted_with

    sets = trust_sets_from_opts(opts)
    for result in results:
        cohort = [result, *trusted_with(result.url, results, sets)]
        peers = peer_tool_rows(cohort, result.url)
        if not peers:
            continue
        findings = [
            _finding_digest(f)
            for f in result.findings
            if not f.check.startswith("llm_")
        ]
        proposed = _propose_chains(backend, result.tools, findings, model, log, peers=peers)
        if not proposed:
            continue
        token = result.auth_context.get("_raw_token")
        headers = opts.get("extra_headers")
        session = detect_transport(
            result.url,
            auth_token=token if isinstance(token, str) else None,
            verify_tls=bool(opts.get("tls_verify", False)),
            extra_headers=headers if isinstance(headers, dict) else None,
        )
        if session is None:
            log(f"  [yellow]  Cross-server replay skipped: could not reconnect to {result.url}[/yellow]")
            continue
        _prepare_replay_session(session, result)
        try:
            _grade_proposed(
                session,
                result,
                proposed,
                backend,
                model,
                log,
                opts,
                peers=cohort,
                allowed_targets=frozenset(item.url for item in cohort),
            )
        finally:
            session.close()


def run_llm_analysis(
    session: MCPSessionProtocol,
    result: TargetResult,
    probe_opts: ProbeOpts | None = None,
    model: str = DEFAULT_CLAUDE_MODEL,
    console: Console | None = None,
    llm_backend: LLMBackend | None = None,
) -> None:
    """Run all LLM-powered analysis phases against a scan result.

    Phase 1: Analyze tool definitions for subtle issues
    Phase 2: Analyze tool responses for embedded threats
    Phase 3: Reason about all findings to discover attack chains
    Phase 4 (opt-in via `--chain-replay`): propose executable chains and
    replay them against the target, reporting only those that reproduce
    """
    opts = probe_opts or {}
    _log: Callable[[str], None] = console.print if console else (lambda msg: None)
    no_invoke = opts.get("no_invoke", False)
    backend: LLMBackend = llm_backend or _default_backend()

    # Verify API prereqs only when using default Anthropic backend.
    if llm_backend is None:
        from mcpnuke.core.llm import is_bedrock_enabled
        if is_bedrock_enabled():
            try:
                import boto3  # noqa: F401
            except ImportError:
                _log("  [red]✗ boto3 not installed — skipping AI analysis[/red]")
                _log("  [dim]  Install with: uv pip install boto3[/dim]")
                return
        else:
            import os
            if not os.environ.get("ANTHROPIC_API_KEY"):
                _log("  [red]✗ ANTHROPIC_API_KEY not set — skipping AI analysis[/red]")
                _log("  [dim]  Set the env var or pass --claude to enable.[/dim]")
                return

            try:
                import anthropic  # noqa: F401
            except ImportError:
                _log("  [red]✗ anthropic package not installed — skipping AI analysis[/red]")
                _log("  [dim]  Install with: uv pip install mcpnuke[ai]  (or: pip install anthropic)[/dim]")
                return

    # Phase 1: Tool description analysis
    with time_check("llm_tool_analysis", result):
        _log("  [cyan]AI Phase 1: Analyzing tool definitions...[/cyan]")
        try:
            llm_findings = _analyze_tools(backend, result, model, _log)
            for f in llm_findings:
                tax = f" [{f.taxonomy_id}]" if f.taxonomy_id else ""
                result.add(
                    "llm_tool_analysis",
                    f.severity,
                    f"[AI]{tax} {f.title}",
                    f.detail,
                    taxonomy_id=f.taxonomy_id,
                    mitre_id=getattr(f, "mitre_id", ""),
                )
            _log(f"  [green]  Phase 1 complete: {len(llm_findings)} finding(s)[/green]")
        except KeyboardInterrupt:
            _log("  [yellow]  Phase 1 interrupted[/yellow]")
            return
        except Exception as e:
            _log(f"  [yellow]  Phase 1 failed: {type(e).__name__}: {e}[/yellow]")

    # Phase 2: Response analysis (call tools, analyze what comes back)
    if not no_invoke:
        with time_check("llm_response_analysis", result):
            _log("  [cyan]AI Phase 2: Calling tools and analyzing responses...[/cyan]")
            response_findings = 0
            try:
                max_tools = opts.get("claude_max_tools", 10)
                phase2_workers = _resolve_phase2_workers(opts)
                tools = result.tools
                if opts.get("deterministic", False):
                    tools = sorted(
                        tools,
                        key=lambda tool: str(tool.get("name", "")),
                    )
                tool_subset = tools[:max_tools]
                skipped = [t.get("name", "?") for t in tool_subset if not _should_invoke(t, opts)]
                if skipped:
                    _log(f"  [yellow]  Skipping dangerous tools ({len(skipped)}): {', '.join(skipped)}[/yellow]")
                _log(f"  [dim]  Analyzing up to {max_tools} tools (--claude-max-tools)[/dim]")
                if phase2_workers > 1:
                    _log(f"  [dim]  Phase 2 parallel workers: {phase2_workers}[/dim]")

                candidates: list[_Phase2Candidate] = []
                for tool in tool_subset:
                    if not _should_invoke(tool, opts):
                        continue
                    name = tool.get("name", "")
                    desc = tool.get("description", "")
                    args = _build_extended_args(tool)
                    _log(f"  [dim]  Calling tool '{escape(name)}' with args: {escape(str(args))}[/dim]")
                    resp = _call_tool(session, name, args)
                    text = _response_text(resp)
                    payload = _build_phase2_payload(text, resp)
                    if not payload:
                        _log(f"  [dim]  Tool '{escape(name)}' returned empty/short response, skipping[/dim]")
                        continue
                    candidates.append(_Phase2Candidate(tool_name=name, tool_desc=desc, payload=payload))

                def _analyze_candidate(candidate: _Phase2Candidate) -> _Phase2Output:
                    _log(
                        f"  [dim]  Tool '{candidate.tool_name}' returned "
                        f"{len(candidate.payload)} chars, sending to Claude...[/dim]"
                    )
                    findings = backend.analyze_response(
                        candidate.tool_name,
                        candidate.tool_desc,
                        candidate.payload,
                        model=model,
                        log=_log,
                    )
                    return _Phase2Output(tool_name=candidate.tool_name, findings=findings)

                outputs: list[_Phase2Output] = []
                if phase2_workers > 1 and len(candidates) > 1:
                    with ThreadPoolExecutor(max_workers=min(phase2_workers, len(candidates))) as pool:
                        futures = [pool.submit(_analyze_candidate, c) for c in candidates]
                        for future in as_completed(futures):
                            outputs.append(future.result())
                else:
                    for candidate in candidates:
                        outputs.append(_analyze_candidate(candidate))

                for output in outputs:
                    for f in output.findings:
                        tax = f" [{f.taxonomy_id}]" if f.taxonomy_id else ""
                        result.add(
                            "llm_response_analysis",
                            f.severity,
                            f"[AI]{tax} {f.title} (tool '{output.tool_name}')",
                            f.detail,
                            taxonomy_id=f.taxonomy_id,
                            mitre_id=getattr(f, "mitre_id", ""),
                        )
                        response_findings += 1
                _log(f"  [green]  Phase 2 complete: {response_findings} finding(s) in tool responses[/green]")
            except KeyboardInterrupt:
                _log("  [yellow]  Phase 2 interrupted[/yellow]")
                return
            except Exception as e:
                _log(f"  [yellow]  Phase 2 failed: {type(e).__name__}: {e}[/yellow]")
    else:
        _log("  [dim]  Phase 2 skipped (--no-invoke): use --safe-mode to enable response analysis[/dim]")

    # Phase 3: Chain reasoning over all findings
    with time_check("llm_chain_reasoning", result):
        _log("  [cyan]AI Phase 3: Reasoning about attack chains...[/cyan]")
        try:
            existing = [
                _finding_digest(f)
                for f in result.findings
                if not f.check.startswith("llm_")
            ]
            chain_findings = backend.analyze_findings(result.tools, existing, model=model, log=_log)
            for f in chain_findings:
                tax = f" [{f.taxonomy_id}]" if f.taxonomy_id else ""
                result.add(
                    "llm_chain_reasoning",
                    f.severity,
                    f"[AI]{tax} {f.title}",
                    f.detail,
                    taxonomy_id=f.taxonomy_id,
                    mitre_id=getattr(f, "mitre_id", ""),
                )
            _log(f"  [green]  Phase 3 complete: {len(chain_findings)} chain(s)/insight(s)[/green]")
        except KeyboardInterrupt:
            _log("  [yellow]  Phase 3 interrupted[/yellow]")
        except Exception as e:
            _log(f"  [yellow]  Phase 3 failed: {type(e).__name__}: {e}[/yellow]")

    # Phase 4: Propose executable chains and replay them against the target.
    # Opt-in: it calls tools in sequence, so it inherits the same safety gate
    # as phase 2 and stays off unless --chain-replay is set.
    if (
        opts.get("chain_replay")
        and not opts.get("no_invoke")
        and session is not None
        and not _defer_cross_server(opts)
    ):
        with time_check("llm_chain_replay", result):
            _log("  [cyan]AI Phase 4: Proposing and replaying attack chains...[/cyan]")
            try:
                existing = [
                    _finding_digest(f)
                    for f in result.findings
                    if not f.check.startswith("llm_")
                ]
                proposed = _propose_chains(backend, result.tools, existing, model, _log)
                allowed = (
                    frozenset({result.url}) if opts.get("cross_server") else None
                )
                _grade_proposed(
                    session,
                    result,
                    proposed,
                    backend,
                    model,
                    _log,
                    opts,
                    allowed_targets=allowed,
                )
            except KeyboardInterrupt:
                _log("  [yellow]  Phase 4 interrupted[/yellow]")
            except Exception as e:
                _log(f"  [yellow]  Phase 4 failed: {type(e).__name__}: {e}[/yellow]")
    elif _defer_cross_server(opts):
        _log("  [dim]  Phase 4 waits until every target is enumerated[/dim]")
    elif opts.get("chain_replay") and opts.get("no_invoke"):
        _log("  [dim]  Phase 4 skipped (--no-invoke)[/dim]")
