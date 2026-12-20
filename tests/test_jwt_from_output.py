"""Tests for jwt_from_output: grade tokens leaked in server output."""

from __future__ import annotations

import base64
import hmac
import json

from mcpnuke.checks.jwt_from_output import check_jwt_from_output
from mcpnuke.checks.jwt_validation import (
    check_jwt_algorithm,
    check_jwt_audience,
    check_jwt_issuer,
    check_jwt_token_id,
    check_jwt_ttl,
    check_jwt_weak_key,
)
from mcpnuke.core.models import TargetResult


def _b64url(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")


def _make_token(header: dict, claims: dict, key: str = "") -> str:
    h = _b64url(header)
    p = _b64url(claims)
    signing_input = f"{h}.{p}".encode()
    alg_map = {"HS256": "sha256", "HS384": "sha384", "HS512": "sha512"}
    hash_name = alg_map.get(header["alg"], "sha256")
    sig = hmac.new(key.encode("utf-8"), signing_input, hash_name).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode("utf-8").rstrip("=")
    return f"{h}.{p}.{sig_b64}"


def _weak_token() -> str:
    return _make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "x"}, key="secret")


def test_leaked_weak_hs256_fires_jwt_weak_key():
    r = TargetResult(url="http://localhost:9001/mcp")
    r.server_info = {"instructions": f"debug token {_weak_token()}"}
    check_jwt_from_output(r)
    hits = [f for f in r.findings if f.check == "jwt_weak_key"]
    assert hits
    assert hits[0].severity == "CRITICAL"
    assert "output" in hits[0].title.lower()
    assert r.auth_context.get("_raw_token") is None
    blob = " ".join(f.evidence for f in hits)
    assert _weak_token() not in blob


def test_clean_server_info_stays_quiet():
    r = TargetResult(url="http://localhost:9001/mcp")
    r.server_info = {"name": "docs", "version": "1.0"}
    check_jwt_from_output(r)
    assert not any(f.check.startswith("jwt_") for f in r.findings)


def test_presented_token_path_unchanged_when_no_leak():
    token = _make_token(
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "x", "iss": "lab", "aud": "mcp", "jti": "1", "exp": 9999999999, "iat": 1},
        key="v3ry-$tr0ng-r4nd0m-k3y-99!",
    )
    r = TargetResult(url="http://localhost:9001/mcp")
    r.auth_context["_raw_token"] = token
    r.server_info = {"name": "docs"}
    check_jwt_algorithm(r)
    check_jwt_issuer(r)
    check_jwt_audience(r)
    check_jwt_token_id(r)
    check_jwt_ttl(r)
    check_jwt_weak_key(r)
    before = [(f.check, f.severity, f.title) for f in r.findings]
    check_jwt_from_output(r)
    after = [(f.check, f.severity, f.title) for f in r.findings]
    assert after == before
    assert r.auth_context["_raw_token"] == token


def test_timing_recorded():
    r = TargetResult(url="http://localhost:9001/mcp")
    check_jwt_from_output(r)
    assert "jwt_from_output" in r.timings
