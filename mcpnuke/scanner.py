"""Scan orchestration and cross-target analysis."""

import threading
import time
from collections.abc import Callable
from urllib.parse import urlparse

from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)

from mcpnuke.checks import run_all_checks
from mcpnuke.core.constants import DEFAULT_CLAUDE_MODEL
from mcpnuke.core.enumerator import enumerate_server
from mcpnuke.core.models import ProbeOpts, TargetResult
from mcpnuke.core.session import MCPSession, StdioSession, ToolServerSession, detect_transport
from mcpnuke.core.terminal import escape, guard_console
from mcpnuke.core.transports.base import MCPSessionProtocol
from mcpnuke.profile import attribute_findings

console = guard_console(Console())


def _quiet(_msg: str) -> None:
    return None


def _print_log(msg: str) -> None:
    console.print(msg)


def _stdio_short_label(cmd: str) -> str:
    """Extract a compact label from a stdio command string.

    'npx -y github:yuniko-software/minecraft-mcp-server --host ...'
      -> 'stdio://minecraft-mcp-server'
    """
    import re
    parts = cmd.split()
    for p in reversed(parts):
        if p.startswith("-"):
            continue
        name = p.rsplit("/", 1)[-1]
        name = re.sub(r"^@[^/]+/", "", name)
        if name and name not in ("npx", "node", "python", "python3", "uv", "-y"):
            return f"stdio://{name}"
    return f"stdio://{parts[-1]}" if parts else "stdio://unknown"


def _run_ai_analysis(
    session: MCPSessionProtocol,
    result: TargetResult,
    opts: ProbeOpts,
    _log: Callable[[str], None],
) -> None:
    """Optional AI pass after the deterministic checks: Claude or Ollama."""
    if opts.get("claude"):
        from mcpnuke.checks.llm_analysis import run_llm_analysis
        run_llm_analysis(
            session, result,
            probe_opts=opts,
            model=opts.get("claude_model", DEFAULT_CLAUDE_MODEL),
            console=console,
        )
    elif ollama_host := opts.get("ollama_analysis"):
        from mcpnuke.core.llm_ollama import OllamaBackend, run_ensemble_analysis
        ensemble_spec = opts.get("ollama_ensemble")
        if ensemble_spec:
            models = [m.strip() for m in ensemble_spec.replace(",", " ").split() if m.strip()]
            _log(f"  [cyan]AI backend: Ollama ensemble ({ollama_host}, {len(models)} models)[/cyan]")
            run_ensemble_analysis(
                session, result,
                host=ollama_host,
                models=models,
                probe_opts=opts,
                console=console,
            )
        else:
            from mcpnuke.checks.llm_analysis import run_llm_analysis
            ollama_model = opts.get("ollama_model", "qwen2.5:14b")
            _log(f"  [cyan]AI backend: Ollama ({ollama_host}, model={ollama_model})[/cyan]")
            run_llm_analysis(
                session, result,
                probe_opts=opts,
                model=ollama_model,
                console=console,
                llm_backend=OllamaBackend(host=ollama_host, model=ollama_model),
            )
    elif openai_url := opts.get("openai_url"):
        from mcpnuke.checks.llm_analysis import run_llm_analysis
        from mcpnuke.core.llm_openai import OpenAICompatBackend

        openai_model = opts.get("openai_model") or ""
        _log(
            f"  [cyan]AI backend: OpenAI-compat ({escape(openai_url)}, "
            f"model={escape(openai_model)})[/cyan]"
        )
        run_llm_analysis(
            session,
            result,
            probe_opts=opts,
            model=openai_model,
            console=console,
            llm_backend=OpenAICompatBackend(
                base_url=openai_url,
                model=openai_model,
                api_key=opts.get("openai_api_key"),
            ),
        )
    elif opts.get("opencode"):
        from mcpnuke.checks.llm_analysis import run_llm_analysis
        from mcpnuke.core.llm_opencode import DEFAULT_OPENCODE_BIN, OpenCodeBackend

        opencode_bin = opts.get("opencode_bin") or DEFAULT_OPENCODE_BIN
        opencode_model = opts.get("opencode_model")
        label = opencode_model or "default"
        _log(
            f"  [cyan]AI backend: OpenCode CLI ({escape(opencode_bin)}, "
            f"model={escape(label)}, sandbox=deny-all)[/cyan]"
        )
        run_llm_analysis(
            session,
            result,
            probe_opts=opts,
            model=label,
            console=console,
            llm_backend=OpenCodeBackend(
                binary=opencode_bin,
                model=opencode_model,
            ),
        )


def scan_stdio_target(
    cmd: str,
    timeout: float = 25.0,
    verbose: bool = False,
    probe_opts: ProbeOpts | None = None,
    inherit_env: tuple[str, ...] = (),
) -> TargetResult:
    """Scan a local MCP server launched via stdin/stdout."""
    label = _stdio_short_label(cmd)
    result = TargetResult(url=label)
    t_start = time.time()

    opts = probe_opts or {}
    _log: Callable[[str], None] = _print_log if verbose else _quiet

    console.print(f"\n[bold cyan]▶ {label}[/bold cyan]")
    console.print(f"  [dim]Launching subprocess: {cmd}[/dim]")

    try:
        session = StdioSession(cmd, timeout=timeout, inherit=inherit_env)
    except Exception as e:
        console.print(f"  [red]✗[/red] Failed to launch: {e}")
        result.transport = "stdio-error"
        result.error = str(e)
        result.timings["total"] = time.time() - t_start
        return result

    if not session.wait_ready(timeout=10.0):
        console.print("  [red]✗[/red] Subprocess not ready (exited or timed out)")
        result.transport = "stdio-error"
        result.error = "Process not ready"
        session.close()
        result.timings["total"] = time.time() - t_start
        return result

    result.transport = "stdio"
    console.print(f"  [green]✓[/green] Transport=stdio  pid={session._proc.pid}")

    if opts.get("auth_context_summary"):
        result.auth_context.update(opts["auth_context_summary"])

    enumerate_server(
        session,
        result,
        verbose=verbose,
        log=_log,
        max_pages=opts.get("max_pages", 20),
        protocol_mode=opts.get("protocol_mode", "auto"),
    )

    if result.server_info:
        si = result.server_info.get("serverInfo", {})
        if si:
            console.print(
                f"  [dim]Server: {escape(str(si.get('name', '?')))} v{escape(str(si.get('version', '?')))}[/dim]"
            )

    console.print(
        f"  [dim]Tools={len(result.tools)} "
        f"Resources={len(result.resources)} "
        f"Prompts={len(result.prompts)}[/dim]"
    )

    run_all_checks(
        session,
        result,
        [],
        verbose=verbose,
        probe_opts=opts,
        log=_log,
    )

    from mcpnuke.checks import run_cross_target_checks
    run_cross_target_checks([result], verbose=verbose)

    _run_ai_analysis(session, result, opts, _log)
    if profile := opts.get("profile"):
        attribute_findings(profile, [result])

    if session.stream_lost:
        result.note_check_error("transport", session.stream_lost)
    session.close()
    result.timings["total"] = time.time() - t_start
    console.print(
        f"  [dim]Done in {result.timings['total']:.1f}s  "
        f"findings={len(result.findings)}  score={result.risk_score()}[/dim]"
    )
    return result


def scan_target(
    url: str,
    all_results: list[TargetResult],
    timeout: float = 25.0,
    verbose: bool = False,
    auth_token: str | None = None,
    probe_opts: ProbeOpts | None = None,
) -> TargetResult:
    result = TargetResult(url=url)
    t_start = time.time()
    console.print(f"\n[bold cyan]▶ {url}[/bold cyan]")

    opts = probe_opts or {}
    _log: Callable[[str], None] = _print_log if verbose else _quiet
    detect_errors: list[str] = []
    session = detect_transport(
        url, connect_timeout=timeout, verbose=verbose, auth_token=auth_token,
        verify_tls=bool(opts.get("tls_verify", False)),
        extra_headers=opts.get("extra_headers"),
        tool_names_file=opts.get("tool_names_file"),
        log=_log,
        errors=detect_errors,
    )

    if not session:
        console.print(f"  [red]✗[/red] No MCP transport found on {url}")
        detail = "Tried SSE + HTTP POST + ToolServer on common paths"
        if detect_errors:
            console.print(f"    [dim]{escape(detect_errors[0])}[/dim]")
            detail += ". Probe errors: " + "; ".join(detect_errors[:3])
        result.transport = "none"
        result.add("transport", "HIGH", "No MCP endpoint found", detail)
        # Inference backend probe runs independently of MCP transport
        if opts.get("inference_host") or opts.get("inference_scan"):
            from mcpnuke.checks.inference_backend import check_inference_backend, check_model_integrity
            check_inference_backend(result, probe_opts=opts)
            if opts.get("inference_baseline") or opts.get("save_inference_baseline"):
                check_model_integrity(result, probe_opts=opts)
        result.timings["total"] = time.time() - t_start
        return result

    if isinstance(session, ToolServerSession):
        transport_label = "ToolServer"
        fp = session.fingerprint
        if fp:
            fp_parts = []
            if fp.get("framework"):
                fp_parts.append(f"framework={fp['framework']}")
            if fp.get("server_header"):
                fp_parts.append(f"server={fp['server_header']}")
            if fp_parts:
                transport_label += f" ({', '.join(fp_parts)})"
    elif hasattr(session, "sse_url") and session.sse_url:
        transport_label = "SSE"
    else:
        transport_label = "HTTP"
    result.transport = transport_label
    console.print(
        f"  [green]✓[/green] Transport={transport_label}"
        f"  post_url={session.post_url}"
    )

    # Credentials must land on the result before enumerate: the anonymous
    # initialize finding reads scanned_anonymously(). Applying the summary
    # afterwards made --auth-token still claim the handshake was unauthenticated.
    if auth_token:
        result.auth_context.setdefault("_raw_token", auth_token)
    if opts.get("auth_context_summary"):
        result.auth_context.update(opts["auth_context_summary"])

    base = ""
    sse_path = ""
    if hasattr(session, "sse_url") and session.sse_url:
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        sse_path = urlparse(session.sse_url).path

    enumerate_server(
        session,
        result,
        verbose=verbose,
        log=_log,
        max_pages=opts.get("max_pages", 20),
        protocol_mode=opts.get("protocol_mode", "auto"),
    )

    # Print server info if available
    if result.server_info:
        si = result.server_info.get("serverInfo", {})
        if si:
            console.print(
                f"  [dim]Server: {escape(str(si.get('name', '?')))} v{escape(str(si.get('version', '?')))}[/dim]"
            )

    console.print(
        f"  [dim]Tools={len(result.tools)} "
        f"Resources={len(result.resources)} "
        f"Prompts={len(result.prompts)}[/dim]"
    )

    run_all_checks(
        session,
        result,
        all_results,
        base=base,
        sse_path=sse_path,
        verbose=verbose,
        probe_opts=probe_opts or {},
        log=_log,
    )

    from mcpnuke.checks import run_cross_target_checks
    run_cross_target_checks([result], verbose=verbose)

    _run_ai_analysis(session, result, opts, _log)
    if profile := opts.get("profile"):
        attribute_findings(profile, [result])

    if isinstance(session, MCPSession) and session.stream_lost:
        result.note_check_error("transport", session.stream_lost)
    session.close()
    result.timings["total"] = time.time() - t_start
    console.print(
        f"  [dim]Done in {result.timings['total']:.1f}s  "
        f"findings={len(result.findings)}  score={result.risk_score()}[/dim]"
    )
    return result


def run_parallel(
    urls: list[str],
    timeout: float = 25.0,
    workers: int = 4,
    verbose: bool = False,
    auth_token: str | None = None,
    probe_opts: ProbeOpts | None = None,
) -> list[TargetResult]:
    results: list[TargetResult] = []
    lock = threading.Lock()

    progress = Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    )
    task = progress.add_task(
        f"Scanning {len(urls)} target(s)", total=len(urls)
    )

    with progress:

        def worker(url: str) -> None:
            with lock:
                snapshot = list(results)
            try:
                r = scan_target(
                    url, snapshot, timeout=timeout, verbose=verbose,
                    auth_token=auth_token, probe_opts=probe_opts,
                )
            except Exception as exc:
                # Dropped, the target vanished and --fail-on passed.
                r = TargetResult(url=url)
                r.note_check_error("scan", exc)
            with lock:
                results.append(r)
            progress.advance(task)

        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            futures = [ex.submit(worker, u) for u in urls]
            concurrent.futures.wait(futures)

    from mcpnuke.checks import run_cross_target_checks
    from mcpnuke.core.trust import trust_sets_from_opts

    run_cross_target_checks(
        results,
        verbose=verbose,
        trust_sets=trust_sets_from_opts(probe_opts),
    )

    from mcpnuke.checks.llm_analysis import replay_cross_server
    replay_cross_server(results, probe_opts, console=console if verbose else None)

    return results
