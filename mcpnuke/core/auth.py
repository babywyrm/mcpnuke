"""OAuth2/OIDC authentication support for mcpnuke."""

import argparse
import base64
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from mcpnuke.core.constants import MCP_INIT_PARAMS
from mcpnuke.core.transports.http import build_http_client
from mcpnuke.patterns.credentials import redact_credentials


@dataclass
class AuthInfo:
    """Auth requirements discovered from an MCP server."""
    requires_auth: bool = False
    auth_type: str = ""
    realm: str = ""
    token_endpoint: str = ""
    issuer: str = ""
    www_authenticate: str = ""
    # Set when detection did not finish; requires_auth=False then proves nothing.
    error: str = ""

    def summary(self) -> str:
        parts = []
        if self.auth_type:
            parts.append(f"type={self.auth_type}")
        if self.realm:
            parts.append(f"realm={self.realm}")
        if self.issuer:
            parts.append(f"issuer={self.issuer}")
        if self.token_endpoint:
            parts.append(f"token_endpoint={self.token_endpoint}")
        return ", ".join(parts) if parts else "unknown"


def parse_header_kv_pairs(values: list[str] | None) -> dict[str, str]:
    """Parse repeated KEY:VALUE CLI header flags into a dict."""
    headers: dict[str, str] = {}
    for raw in values or []:
        if ":" not in raw:
            raise ValueError(f"Invalid header format {raw!r}; expected KEY:VALUE")
        key, value = raw.split(":", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            raise ValueError(f"Invalid header format {raw!r}; key cannot be empty")
        headers[key] = value
    return headers


# What json.loads raises on bytes a server chose: bad syntax or encoding
# is a ValueError, nesting deeper than the interpreter stack a RecursionError.
_BAD_JSON: tuple[type[Exception], ...] = (ValueError, RecursionError)


def _decode_jwt_part(token: str, index: int) -> dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) < 2:
        return None
    part = parts[index]
    try:
        data = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)).decode("utf-8"))
    except _BAD_JSON:
        return None
    return data if isinstance(data, dict) else None


def decode_jwt_header(token: str) -> dict[str, Any] | None:
    """Decode the JWT header (JOSE header) without signature validation."""
    return _decode_jwt_part(token, 0)


def decode_jwt_claims(token: str) -> dict[str, Any] | None:
    """Decode JWT payload claims without signature validation."""
    return _decode_jwt_part(token, 1)


def _json_or_none(r: httpx.Response) -> object:
    try:
        return r.json()
    except _BAD_JSON:
        return None


def _oidc_config(client: httpx.Client, url: str, timeout: float) -> dict[str, str]:
    """The string fields of the discovery document at *url*, or {}.

    The scanned server may have named *url*, so anything else is dropped.
    """
    try:
        r = client.get(url, timeout=timeout)
    except (httpx.HTTPError, httpx.InvalidURL):
        return {}
    doc = _json_or_none(r) if r.status_code == 200 else None
    if not isinstance(doc, dict):
        return {}
    return {k: v for k, v in doc.items() if isinstance(v, str)}


def summarize_jwt_claims(claims: dict[str, Any]) -> dict[str, Any]:
    """Return a minimal JWT claim summary useful for scan context."""
    keep = (
        "iss",
        "sub",
        "aud",
        "exp",
        "nbf",
        "iat",
        "jti",
        "azp",
        "scope",
        "scp",
        "client_id",
    )
    out: dict[str, Any] = {}
    for key in keep:
        if key in claims:
            out[key] = claims[key]
    return out


def summarize_introspection(introspection: dict[str, Any]) -> dict[str, Any]:
    """Return a minimal, stable summary from token introspection output."""
    keep = (
        "active",
        "scope",
        "client_id",
        "sub",
        "iss",
        "aud",
        "exp",
        "iat",
        "nbf",
        "token_type",
        "username",
    )
    out: dict[str, Any] = {}
    for key in keep:
        if key in introspection:
            out[key] = introspection[key]
    return out


def fetch_token_introspection(
    introspect_url: str,
    token: str,
    client_id: str | None = None,
    client_secret: str | None = None,
    timeout: float = 10.0,
    verify_tls: bool = False,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Call OAuth2 token introspection endpoint and return JSON body."""
    headers: dict[str, str] = {"Content-Type": "application/x-www-form-urlencoded"}
    if extra_headers:
        headers.update(extra_headers)
    data: dict[str, str] = {"token": token}
    if client_id:
        data["client_id"] = client_id
    if client_secret:
        data["client_secret"] = client_secret

    client = build_http_client(
        verify_tls=verify_tls, timeout=timeout, follow_redirects=False, home_url=introspect_url
    )
    try:
        r = client.post(introspect_url, data=data, headers=headers)
        if r.status_code != 200:
            raise RuntimeError(
                f"Token introspection failed: HTTP {r.status_code} from {introspect_url}\n"
                f"Response: {redact_credentials(r.text)[:500]}"
            )
        body = r.json()
        if not isinstance(body, dict):
            raise RuntimeError("Token introspection response was not a JSON object")
        return body
    except (httpx.HTTPError, ValueError, RecursionError) as e:
        raise RuntimeError(f"Token introspection error: {e}") from e
    finally:
        client.close()


def summarize_jwks(jwks: dict[str, Any]) -> dict[str, Any]:
    """Summarize JWKS key metadata for operator visibility."""
    keys = jwks.get("keys", [])
    if not isinstance(keys, list):
        keys = []
    kids: list[str] = []
    kty: set[str] = set()
    alg: set[str] = set()
    for key in keys:
        if not isinstance(key, dict):
            continue
        kid = key.get("kid")
        if isinstance(kid, str):
            kids.append(kid)
        if isinstance(key.get("kty"), str):
            kty.add(key["kty"])
        if isinstance(key.get("alg"), str):
            alg.add(key["alg"])
    return {
        "key_count": len(keys),
        "kids": sorted(kids)[:10],
        "kty": sorted(kty),
        "alg": sorted(alg),
    }


def fetch_jwks(
    jwks_url: str,
    timeout: float = 10.0,
    verify_tls: bool = False,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Fetch JWKS document and return parsed JSON."""
    headers: dict[str, str] = {}
    if extra_headers:
        headers.update(extra_headers)
    client = build_http_client(
        verify_tls=verify_tls, timeout=timeout, follow_redirects=False, home_url=jwks_url
    )
    try:
        r = client.get(jwks_url, headers=headers)
        if r.status_code != 200:
            raise RuntimeError(
                f"JWKS fetch failed: HTTP {r.status_code} from {jwks_url}\n"
                f"Response: {redact_credentials(r.text)[:500]}"
            )
        body = r.json()
        if not isinstance(body, dict):
            raise RuntimeError("JWKS response was not a JSON object")
        return body
    except (httpx.HTTPError, ValueError, RecursionError) as e:
        raise RuntimeError(f"JWKS fetch error: {e}") from e
    finally:
        client.close()


def detect_auth_requirements(
    url: str,
    timeout: float = 5.0,
    verify_tls: bool = False,
    extra_headers: dict[str, str] | None = None,
) -> AuthInfo:
    """Probe an MCP endpoint for authentication requirements.

    Sends an unauthenticated initialize and examines the response.
    If 401/403, parses WWW-Authenticate and tries OIDC discovery.
    """
    info = AuthInfo()
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path.rstrip("/") or "/mcp"
    post_url = base + path

    base_headers: dict[str, str] = {"Content-Type": "application/json"}
    if extra_headers:
        base_headers.update(extra_headers)

    client = build_http_client(
        verify_tls=verify_tls, timeout=timeout, follow_redirects=True, home_url=base
    )
    try:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": MCP_INIT_PARAMS,
        }
        r = client.post(
            post_url,
            json=payload,
            headers=base_headers,
        )

        if r.status_code in (401, 403):
            info.requires_auth = True
            www_auth = r.headers.get("www-authenticate", "")
            info.www_authenticate = www_auth

            if www_auth.lower().startswith("bearer"):
                info.auth_type = "bearer"
                # Parse realm="..." from WWW-Authenticate: Bearer realm="..."
                import re
                realm_match = re.search(r'realm="([^"]+)"', www_auth, re.IGNORECASE)
                if realm_match:
                    info.realm = realm_match.group(1)
            elif www_auth.lower().startswith("basic"):
                info.auth_type = "basic"
            else:
                info.auth_type = "bearer"  # assume bearer for MCP

            # Check JSON body for auth hints
            body = _json_or_none(r)
            err = body.get("error") if isinstance(body, dict) else None
            msg = err.get("message") if isinstance(err, dict) else None
            if isinstance(msg, str) and ("bearer" in msg.lower() or "token" in msg.lower()):
                info.auth_type = "bearer"

            # Try OIDC discovery if we have a realm URL
            if info.realm:
                _discover_oidc(client, info.realm, info)

            # Try common Keycloak patterns from the server URL
            if not info.token_endpoint:
                _try_keycloak_discovery(client, base, info)

        elif r.status_code in (200, 202):
            info.requires_auth = False
            # Check if tools/list requires auth even though initialize doesn't
            body = _json_or_none(r)
            if isinstance(body, dict) and "result" in body:
                tr = client.post(
                    post_url,
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                    headers=base_headers,
                )
                if tr.status_code in (401, 403):
                    info.requires_auth = True
                    info.auth_type = "bearer"
                    www_auth = tr.headers.get("www-authenticate", "")
                    info.www_authenticate = www_auth
                    import re
                    realm_match = re.search(r'realm="([^"]+)"', www_auth, re.IGNORECASE)
                    if realm_match:
                        info.realm = realm_match.group(1)
                    if info.realm:
                        _discover_oidc(client, info.realm, info)

    except (httpx.HTTPError, httpx.InvalidURL) as e:
        info.error = f"{type(e).__name__}: {redact_credentials(str(e))[:300]}"
    finally:
        client.close()

    return info


def _discover_oidc(client: httpx.Client, issuer_url: str, info: AuthInfo) -> None:
    """Try to fetch OIDC configuration from an issuer URL."""
    issuer_url = issuer_url.rstrip("/")
    doc = _oidc_config(client, f"{issuer_url}/.well-known/openid-configuration", 5)
    if doc:
        info.issuer = doc.get("issuer", issuer_url)
        info.token_endpoint = doc.get("token_endpoint", "")


def _try_keycloak_discovery(client: httpx.Client, base: str, info: AuthInfo) -> None:
    """Try common Keycloak realm paths for OIDC discovery."""
    # Common patterns: /realms/{name}/.well-known/openid-configuration
    # Try to find realm name from existing info or common names
    realm_names = ["master"]
    if info.realm:
        parsed = urlparse(info.realm)
        path_parts = parsed.path.strip("/").split("/")
        if "realms" in path_parts:
            idx = path_parts.index("realms")
            if idx + 1 < len(path_parts):
                realm_names.insert(0, path_parts[idx + 1])

    for realm in realm_names:
        for keycloak_base in [base, f"{base}:8080"]:
            doc = _oidc_config(client, f"{keycloak_base}/realms/{realm}/.well-known/openid-configuration", 3)
            if doc:
                info.issuer = doc.get("issuer", "")
                info.token_endpoint = doc.get("token_endpoint", "")
                if info.token_endpoint:
                    return


def fetch_client_credentials_token(
    oidc_url: str,
    client_id: str,
    client_secret: str,
    timeout: float = 10.0,
    scope: str | None = None,
    resource: str | None = None,
    verify_tls: bool = False,
    extra_headers: dict[str, str] | None = None,
    pin_host: str | None = None,
) -> str:
    """Fetch an access token using OAuth2 client_credentials grant.

    Args:
        oidc_url: OIDC issuer URL (e.g. http://keycloak:8080/realms/warbird)
                  or direct token endpoint URL.
        client_id: OAuth2 client ID.
        client_secret: OAuth2 client secret.

    Returns:
        Access token string.

    Raises:
        RuntimeError on failure.
    """
    oidc_url = oidc_url.rstrip("/")

    # Determine token endpoint
    token_endpoint = ""
    if "/token" in oidc_url:
        # Direct token endpoint provided
        token_endpoint = oidc_url
    else:
        # Try OIDC discovery
        with build_http_client(
            verify_tls=verify_tls, timeout=timeout, follow_redirects=False, home_url=oidc_url
        ) as client:
            doc = _oidc_config(client, f"{oidc_url}/.well-known/openid-configuration", timeout)
        token_endpoint = doc.get("token_endpoint", "")

        if not token_endpoint:
            # Fallback: assume standard path
            token_endpoint = f"{oidc_url}/protocol/openid-connect/token"

    _require_host(token_endpoint, pin_host)

    data: dict[str, str] = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
    }
    if scope:
        data["scope"] = scope
    # RFC 8707. Issuers that honor it set aud to this URI instead of the client id.
    if resource:
        data["resource"] = resource

    headers: dict[str, str] = {"Content-Type": "application/x-www-form-urlencoded"}
    if extra_headers:
        headers.update(extra_headers)

    client = build_http_client(
        verify_tls=verify_tls, timeout=timeout, follow_redirects=False, home_url=token_endpoint
    )
    try:
        r = client.post(
            token_endpoint,
            data=data,
            headers=headers,
        )
        if r.status_code != 200:
            raise RuntimeError(
                f"Token fetch failed: HTTP {r.status_code} from {token_endpoint}\n"
                f"Response: {redact_credentials(r.text)[:500]}"
            )
        body = r.json()
        if not isinstance(body, dict):
            raise RuntimeError("Token response was not a JSON object")
        token = body.get("access_token")
        if not isinstance(token, str) or not token:
            raise RuntimeError(f"No access_token in response (keys: {', '.join(sorted(body))})")
        return token
    except (httpx.HTTPError, ValueError, RecursionError) as e:
        raise RuntimeError(f"Token fetch error: {e}") from e
    finally:
        client.close()


def read_secret_file(path: str) -> str:
    """Read a token or client secret. Trailing whitespace is not part of it."""
    file = Path(path)
    if not file.is_file():
        raise RuntimeError(f"secret file not found: {path}")
    value = file.read_text().strip()
    if not value:
        raise RuntimeError(f"secret file is empty: {path}")
    return value


def load_auth_secret_files(args: argparse.Namespace) -> None:
    """Fill empty auth fields from files. An explicit value wins."""
    token_file = getattr(args, "auth_token_file", None)
    if not getattr(args, "auth_token", None) and token_file:
        args.auth_token = read_secret_file(token_file)
    second_token_file = getattr(args, "second_auth_token_file", None)
    if not getattr(args, "second_auth_token", None) and second_token_file:
        args.second_auth_token = read_secret_file(second_token_file)
    secret_file = getattr(args, "client_secret_file", None)
    if not getattr(args, "client_secret", None) and secret_file:
        args.client_secret = read_secret_file(secret_file)
    second_secret_file = getattr(args, "second_client_secret_file", None)
    if not getattr(args, "second_client_secret", None) and second_secret_file:
        args.second_client_secret = read_secret_file(second_secret_file)
    openai_key_file = getattr(args, "openai_api_key_file", None)
    if not getattr(args, "openai_api_key", None) and openai_key_file:
        args.openai_api_key = read_secret_file(openai_key_file)


def _require_host(url: str, pin_host: str | None) -> None:
    """Refuse an auto-detected auth URL that left the scanned host."""
    if pin_host is not None and urlparse(url).hostname != pin_host:
        raise RuntimeError(
            f"Auto-detected token endpoint {url} is not on the scanned host "
            f"{pin_host}. The scanned server chose it, so the client secret "
            "is not sent there. Pass --oidc-url to trust an identity provider "
            "explicitly."
        )


def _resolve_oidc_client_credentials(
    args: argparse.Namespace,
    *,
    client_id: str,
    client_secret: str,
    scope: str | None,
) -> str:
    """Acquire an access token via OIDC client_credentials with host-pin guard."""
    oidc_url = getattr(args, "oidc_url", None)
    pin_host: str | None = None
    verify_tls = bool(getattr(args, "tls_verify", False))
    resource = getattr(args, "oidc_resource", None)
    extra_headers = parse_header_kv_pairs(getattr(args, "header", None))
    if not oidc_url:
        # Try to auto-detect from the first target
        targets = getattr(args, "targets", None)
        if targets:
            info = detect_auth_requirements(
                targets[0],
                verify_tls=verify_tls,
                extra_headers=extra_headers,
            )
            if info.error:
                raise RuntimeError(f"Auth detection failed on {targets[0]}: {info.error}. Provide --oidc-url.")
            if info.token_endpoint:
                # Extract issuer from token endpoint
                oidc_url = info.issuer or info.token_endpoint.rsplit("/protocol/", 1)[0]
            # The scanned server named this issuer, so it would also choose
            # where the client secret goes. Keep it on the scanned host.
            pin_host = urlparse(targets[0]).hostname
            if oidc_url:
                _require_host(oidc_url, pin_host)

        if not oidc_url:
            raise RuntimeError(
                "Cannot determine OIDC URL. Provide --oidc-url or ensure the target "
                "server advertises auth requirements."
            )

    return fetch_client_credentials_token(
        oidc_url,
        client_id,
        client_secret,
        scope=scope,
        resource=resource,
        verify_tls=verify_tls,
        extra_headers=extra_headers,
        pin_host=pin_host,
    )


def resolve_auth_token(args: argparse.Namespace) -> str | None:
    """Resolve the auth token from CLI args (direct token or OIDC client credentials)."""
    token = getattr(args, "auth_token", None)
    if isinstance(token, str) and token:
        return token

    client_id = getattr(args, "client_id", None)
    client_secret = getattr(args, "client_secret", None)

    if not client_id or not client_secret:
        return None

    return _resolve_oidc_client_credentials(
        args,
        client_id=client_id,
        client_secret=client_secret,
        scope=getattr(args, "oidc_scope", None),
    )


def resolve_second_auth_token(args: argparse.Namespace) -> str | None:
    """Resolve the second-principal bearer token (direct token or OIDC client credentials)."""
    token = getattr(args, "second_auth_token", None)
    if isinstance(token, str) and token:
        return token

    client_id = getattr(args, "second_client_id", None)
    client_secret = getattr(args, "second_client_secret", None)
    if not client_id or not client_secret:
        return None

    scope = getattr(args, "second_oidc_scope", None) or getattr(args, "oidc_scope", None)
    return _resolve_oidc_client_credentials(
        args,
        client_id=client_id,
        client_secret=client_secret,
        scope=scope,
    )
