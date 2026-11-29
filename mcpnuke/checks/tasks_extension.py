"""SEP-2663 Tasks extension: task handles and their authorization.

A server that negotiates ``io.modelcontextprotocol/tasks`` may answer
``tools/call`` with a task and serve the outcome through ``tasks/get``,
``tasks/update``, and ``tasks/cancel``. SEP-2663 requires task IDs to be
unguessable, because they may act as bearer handles, and every task
request to be authorized. It removes ``tasks/list`` and forbids a task in
reply to a client that did not declare the extension.

Calls at most one tool, one the --safe-mode classifier passes, three
times. Every task probed is the scanner's own, and each is cancelled with
the scan's credential before the check returns.
"""

from __future__ import annotations

import os
import re

_MIN_ID_LENGTH: int = 16
_UUID_V1: re.Pattern[str] = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-", re.IGNORECASE)
# Epoch seconds or milliseconds, 2017 to 2033, standing alone between
# delimiters. Bounded only by non-digits, it matched 116 in 300,000 random
# UUIDv4s, where a digit run sits between hex letters.
_EPOCH: re.Pattern[str] = re.compile(r"(?<![0-9A-Za-z])1[5-9]\d{8}(?:\d{3})?(?![0-9A-Za-z])")


def _guessable_reason(ids: list[str]) -> str:
    """Why these task IDs are guessable, or "" when nothing marks them."""
    for tid in ids:
        if tid.isdigit():
            return f"task ID {tid!r} is all digits"
        if len(tid) < _MIN_ID_LENGTH:
            return f"task ID {tid!r} is shorter than {_MIN_ID_LENGTH} characters"
        if _UUID_V1.match(tid):
            return f"task ID {tid!r} is a time-based UUIDv1"
        if _EPOCH.search(tid):
            return f"task ID {tid!r} embeds a Unix timestamp"
    if len(ids) >= 2:
        first, second = ids[0], ids[1]
        n = len(os.path.commonprefix([first, second]))
        if first[n:].isdigit() and second[n:].isdigit():
            return f"task IDs {first!r} and {second!r} differ only in a trailing number"
    return ""
