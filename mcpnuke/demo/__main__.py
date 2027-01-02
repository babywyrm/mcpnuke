"""CLI runner for the built-in zero-Docker Acme Corp demo MCP server."""

from __future__ import annotations

import argparse
import signal
import threading
from types import FrameType

from mcpnuke.demo.acme_server import AcmeDemoServer


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m mcpnuke.demo",
        description="Start the local Acme Corp vulnerable demo MCP server (10/10 OWASP).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host (default: 127.0.0.1, loopback only).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="TCP port to bind (default: 8765; use 0 for an ephemeral free port).",
    )
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="Allow binding a non-loopback interface (not recommended).",
    )
    args = parser.parse_args(argv)

    server = AcmeDemoServer(
        host=args.host,
        port=args.port,
        allow_remote=args.allow_remote,
    )
    stop_event = threading.Event()

    def _shutdown(_signum: int, _frame: FrameType | None) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    server.start()
    print(f"MCPNUKE_DEMO_URL={server.url}", flush=True)
    try:
        stop_event.wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
