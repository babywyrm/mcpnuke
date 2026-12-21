"""Launch a pinned target, scan it with the real pipeline, normalize the result."""

from __future__ import annotations

import re
import shutil
import tempfile

from mcpnuke.scanner import scan_stdio_target
from tests.oss_targets.targets import Target

# A stopwatch reading, e.g. behavioral_rate_limit's "succeeded in 0.8s".
# Counts are deliberately not touched: "13 tools" changing is real drift.
_ELAPSED = re.compile(r"\b\d+\.\d+s\b")


def launcher_available(launcher: str) -> bool:
    return shutil.which(launcher) is not None


def scan_target(
    target: Target,
    timeout: float = 60.0,
    probe_opts: dict | None = None,
) -> list[dict]:
    """Scan *target* and return its normalized finding set.

    Calls scan_stdio_target — the same function --stdio uses — rather than
    reassembling the pipeline. A harness that drives a private path measures
    that path, not the product: the HTTP fixture made exactly that mistake by
    omitting the auth_context the CLI always sets, and fabricated three
    findings.

    *probe_opts* exists so a claim like "--error-reflection keep reproduces the
    old output" can be checked against these snapshots rather than asserted.
    """
    with tempfile.TemporaryDirectory(prefix="mcpnuke-oss-") as tmpdir:
        command = target.command.format(tmpdir=tmpdir)
        result = scan_stdio_target(command, timeout=timeout, probe_opts=probe_opts)
    # A matching finding set from a scan that stopped early proves nothing.
    assert not result.check_errors, f"{command}: incomplete scan {result.check_errors}"
    return normalize_findings(result.findings)


def normalize_findings(findings: list) -> list[dict]:
    """Reduce findings to the fields that are stable across runs.

    Elapsed times, temp paths and PIDs vary every run; a snapshot containing
    them would never match twice. Evidence blobs are dropped entirely — they
    are large, and they carry both.
    """
    rows = [
        {
            "check": f.check,
            "severity": f.severity,
            "title": _ELAPSED.sub("<duration>", f.title),
        }
        for f in findings
    ]
    rows.sort(key=lambda r: (r["check"], r["severity"], r["title"]))
    return rows
