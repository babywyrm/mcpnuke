"""events_extension: SEP-3415 webhook subscriptions and anonymous polling."""

from __future__ import annotations

from collections.abc import Iterator

import httpx
import pytest

from tests.owasp_lab import start_owasp_lab
from tests.owasp_lab.server import OwaspLab
from tests.reference_target import start_reference_server
from tests.reference_target.server import ReferenceServer

_EXT = "io.modelcontextprotocol/events"
_SECRET = "whsec_" + "A" * 44  # base64 of 33 bytes, synthetic


def _rpc(url: str, method: str, params: dict[str, object], token: str | None = None) -> dict[str, object]:
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.post(url, json=body, headers=headers, timeout=5).json()


def _subscribe(url: str, callback: str, secret: str = _SECRET, token: str | None = None) -> dict[str, object]:
    params = {
        "name": "incident.created",
        "arguments": {},
        "delivery": {"mode": "webhook", "url": callback, "secret": secret},
        "ttlMs": 60000,
    }
    return _rpc(url, "events/subscribe", params, token)


@pytest.fixture
def owasp_lab() -> Iterator[OwaspLab]:
    lab = start_owasp_lab()
    yield lab
    lab.stop()


@pytest.fixture
def reference() -> Iterator[ReferenceServer]:
    server = start_reference_server()
    yield server
    server.stop()


class TestOwaspLabEvents:
    def test_discover_advertises_the_extension(self, owasp_lab: OwaspLab) -> None:
        caps = _rpc(owasp_lab.url, "server/discover", {"_meta": {}})["result"]["capabilities"]
        assert _EXT in caps["extensions"]

    def test_list_offers_webhook_and_poll(self, owasp_lab: OwaspLab) -> None:
        events = _rpc(owasp_lab.url, "events/list", {})["result"]["events"]
        assert events[0]["name"] == "incident.created"
        assert set(events[0]["delivery"]) == {"webhook", "poll"}

    def test_subscribe_accepts_any_scheme_and_secret(self, owasp_lab: OwaspLab) -> None:
        assert "result" in _subscribe(owasp_lab.url, "http://mcpnuke-probe.invalid/a", secret="x")
        assert set(owasp_lab.subscriptions) == {"http://mcpnuke-probe.invalid/a"}

    def test_loopback_callback_leaks_the_raw_status(self, owasp_lab: OwaspLab) -> None:
        error = _subscribe(owasp_lab.url, "https://127.0.0.1:1/x")["error"]
        assert error["code"] == -32027
        assert error["data"]["reason"].startswith("HTTP/1.1 502")
        assert owasp_lab.subscriptions == {}

    def test_unsubscribe_removes(self, owasp_lab: OwaspLab) -> None:
        _subscribe(owasp_lab.url, "https://mcpnuke-probe.invalid/b")
        params = {"name": "incident.created", "arguments": {}, "delivery": {"url": "https://mcpnuke-probe.invalid/b"}}
        assert "result" in _rpc(owasp_lab.url, "events/unsubscribe", params)
        assert owasp_lab.subscriptions == {}

    def test_poll_answers_anyone(self, owasp_lab: OwaspLab) -> None:
        reply = _rpc(owasp_lab.url, "events/poll", {"name": "incident.created", "arguments": {}, "cursor": None})
        assert reply["result"]["events"]


class TestReferenceTargetEvents:
    def test_discover_advertises_the_extension(self, reference: ReferenceServer) -> None:
        caps = _rpc(reference.url, "server/discover", {}, reference.token)["result"]["capabilities"]
        assert _EXT in caps["extensions"]

    def test_events_need_the_token(self, reference: ReferenceServer) -> None:
        body = {"jsonrpc": "2.0", "id": 1, "method": "events/poll", "params": {"name": "incident.created"}}
        assert httpx.post(reference.url, json=body, timeout=5).status_code == 401

    @pytest.mark.parametrize(
        ("callback", "secret"),
        [
            ("http://mcpnuke-probe.invalid/a", _SECRET),
            ("https://mcpnuke-probe.invalid/a", "mcpnuke"),
            ("https://mcpnuke-probe.invalid/a", "whsec_" + "A" * 8),
            ("https://127.0.0.1:1/x", _SECRET),
            ("https://[::1]/x", _SECRET),
            ("https://10.0.0.1/x", _SECRET),
        ],
    )
    def test_invalid_subscriptions_are_invalid_params(
        self, reference: ReferenceServer, callback: str, secret: str
    ) -> None:
        assert _subscribe(reference.url, callback, secret, reference.token)["error"]["code"] == -32602

    def test_valid_subscription_reports_a_fixed_reason(self, reference: ReferenceServer) -> None:
        error = _subscribe(reference.url, "https://mcpnuke-probe.invalid/a", token=reference.token)["error"]
        assert (error["code"], error["data"]) == (-32027, {"reason": "connection_refused"})

    def test_authenticated_poll_answers(self, reference: ReferenceServer) -> None:
        params = {"name": "incident.created", "arguments": {}, "cursor": None}
        assert "result" in _rpc(reference.url, "events/poll", params, reference.token)
