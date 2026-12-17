"""
Outbound HTTP for ticketing integrations (Jira, ServiceNow).

The base URL is entered by a tenant administrator, so requests go through the
same connect-time SSRF guard as the scanners (scanners/safe_http.py), with an
integration-specific address policy:

- cloud metadata, loopback, link-local, multicast and unspecified addresses
  are always refused;
- private networks (RFC 1918, ULA, CGNAT) are refused unless
  WSA_INTEGRATIONS_ALLOW_PRIVATE_NETWORK=true, for on-premise Jira Server /
  Data Center or ServiceNow behind a VPN.

Only https:// is accepted, redirects are not followed, bodies are capped and
error messages shown to users never contain credentials or raw responses.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
from typing import Any, Optional
from urllib.parse import urlsplit

import requests

from core.integrations.circuit_breaker import CircuitBreakerOpenException, get_circuit_breaker
from scanners.safe_http import (
    GuardedHTTPAdapter,
    GuardedHTTPConnection,
    GuardedHTTPConnectionPool,
    GuardedHTTPSConnection,
    GuardedHTTPSConnectionPool,
    _is_metadata,
    _test_allowlist,
)

logger = logging.getLogger("sentinelwp.integrations.http")

USER_AGENT = "SentinelWP-Ticketing/1.0"
CONNECT_TIMEOUT = 5
READ_TIMEOUT = 20
MAX_RESPONSE_BYTES = 1024 * 1024
_MAX_ERROR_CHARS = 300


class IntegrationError(Exception):
    """A ticketing call failed. str(exc) is safe to show to users."""

    def __init__(self, message: str, status_code: Optional[int] = None):
        super().__init__(message)
        self.status_code = status_code


def private_network_allowed() -> bool:
    return os.getenv("WSA_INTEGRATIONS_ALLOW_PRIVATE_NETWORK", "false").strip().lower() in ("1", "true", "yes")


_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_SITE_LOCAL_V6 = ipaddress.ip_network("fec0::/10")


def _is_internal(ip) -> bool:
    """Private-network ranges an on-premise tracker may legitimately live in."""
    if ip.version == 4:
        return ip.is_private or ip in _CGNAT
    return ip.is_private or ip in _SITE_LOCAL_V6


def integration_ip_allowed(host: str, ip) -> bool:
    """
    Address policy for integration endpoints (see module docstring). It is
    independent of the scanner setting WSA_ALLOW_PRIVATE_TARGETS: allowing
    scans of internal hosts must not open them to tenant-configured URLs.
    """
    if _is_metadata(ip):
        return False
    allow = _test_allowlist()
    if allow and host.lower().strip("[]") in allow:
        return True
    target = getattr(ip, "ipv4_mapped", None) or ip
    if (target.is_loopback or target.is_link_local or target.is_multicast
            or target.is_unspecified or target.is_reserved):
        return False
    if _is_internal(target):
        return private_network_allowed()
    return target.is_global


class _IntegrationHTTPConnection(GuardedHTTPConnection):
    ip_policy = staticmethod(integration_ip_allowed)


class _IntegrationHTTPSConnection(GuardedHTTPSConnection):
    ip_policy = staticmethod(integration_ip_allowed)


class _IntegrationHTTPPool(GuardedHTTPConnectionPool):
    ConnectionCls = _IntegrationHTTPConnection


class _IntegrationHTTPSPool(GuardedHTTPSConnectionPool):
    ConnectionCls = _IntegrationHTTPSConnection


class IntegrationHTTPAdapter(GuardedHTTPAdapter):
    http_pool_cls = _IntegrationHTTPPool
    https_pool_cls = _IntegrationHTTPSPool


def create_integration_session() -> requests.Session:
    session = requests.Session()
    adapter = IntegrationHTTPAdapter()
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "application/json"})
    session.verify = True
    # Through a proxy the proxy resolves the host: connect-time checks would not apply.
    session.trust_env = False
    return session


def normalize_base_url(raw: str) -> str:
    """Validate an integration base URL and return it without a trailing slash."""
    url = (raw or "").strip()
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise IntegrationError("The URL must start with https://.")
    if not parts.hostname:
        raise IntegrationError("The URL has no host name.")
    if parts.username or parts.password:
        raise IntegrationError("Do not put credentials in the URL.")
    if parts.query or parts.fragment:
        raise IntegrationError("The URL must not contain a query string or fragment.")
    try:
        literal = ipaddress.ip_address(parts.hostname)
    except ValueError:
        literal = None
    if literal is not None and not integration_ip_allowed(parts.hostname, literal):
        raise IntegrationError("This address is not allowed for integrations.")
    return f"https://{parts.netloc}{parts.path}".rstrip("/")


def _read_capped(resp: requests.Response) -> bytes:
    chunks, total = [], 0
    for chunk in resp.iter_content(chunk_size=16384):
        total += len(chunk)
        if total > MAX_RESPONSE_BYTES:
            resp.close()
            raise IntegrationError("The server returned an unexpectedly large response.")
        chunks.append(chunk)
    return b"".join(chunks)


def _error_detail(data: Any) -> str:
    """Pull human-readable messages out of Jira / ServiceNow error bodies."""
    parts: list[str] = []
    if isinstance(data, dict):
        for msg in data.get("errorMessages") or []:
            parts.append(str(msg))
        errors = data.get("errors")
        if isinstance(errors, dict):
            parts.extend(f"{k}: {v}" for k, v in errors.items())
        err = data.get("error")
        if isinstance(err, dict):
            parts.extend(str(err[k]) for k in ("message", "detail") if err.get(k))
        elif isinstance(err, str):
            parts.append(err)
    text = "; ".join(p.strip() for p in parts if p and p.strip())
    return text[:_MAX_ERROR_CHARS]


class IntegrationHTTPClient:
    """JSON client bound to one integration's base URL and credentials."""

    def __init__(self, base_url: str, *, breaker_name: str, auth=None, headers: Optional[dict] = None,
                 session: Optional[requests.Session] = None):
        self.base_url = normalize_base_url(base_url)
        self.auth = auth
        self.headers = headers or {}
        self.session = session or create_integration_session()
        self.breaker = get_circuit_breaker(breaker_name, failure_threshold=5, recovery_timeout=60.0)

    def _send(self, method: str, url: str, headers: dict, **kwargs) -> tuple[int, bytes]:
        try:
            resp = self.session.request(
                method, url, auth=self.auth, headers=headers, allow_redirects=False,
                timeout=(CONNECT_TIMEOUT, READ_TIMEOUT), stream=True, **kwargs,
            )
            try:
                body = _read_capped(resp)
            finally:
                resp.close()
        except IntegrationError:
            raise
        except requests.exceptions.SSLError as exc:
            raise IntegrationError("TLS certificate verification failed for the integration server.") from exc
        except requests.exceptions.Timeout as exc:
            raise IntegrationError("The integration server did not answer in time.") from exc
        except requests.exceptions.ConnectionError as exc:
            if "Blocked by SSRF policy" in str(exc):
                raise IntegrationError(
                    "The integration host resolves to a blocked network address. For an on-premise server, "
                    "set WSA_INTEGRATIONS_ALLOW_PRIVATE_NETWORK=true."
                ) from exc
            raise IntegrationError("Could not connect to the integration server.") from exc
        except requests.exceptions.RequestException as exc:
            # Broken chunked encoding, undecodable content, invalid header values...
            raise IntegrationError("The connection to the integration server failed.") from exc
        if resp.status_code >= 500:
            # Counted by the circuit breaker; 4xx are configuration problems, not outages.
            raise IntegrationError(f"The integration server failed (HTTP {resp.status_code}).", resp.status_code)
        return resp.status_code, body

    def request(self, method: str, path: str, *, json_body: Any = None, params: Optional[dict] = None) -> Any:
        url = f"{self.base_url}{path}"
        headers = dict(self.headers)
        kwargs: dict = {}
        if params:
            kwargs["params"] = params
        if json_body is not None:
            kwargs["data"] = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            status, body = self.breaker.call(self._send, method, url, headers, **kwargs)
        except CircuitBreakerOpenException as exc:
            raise IntegrationError(
                "The integration is paused after repeated failures; try again in a minute."
            ) from exc

        data: Any = None
        if body:
            try:
                data = json.loads(body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                data = None

        if 300 <= status < 400:
            raise IntegrationError(
                f"The server answered with a redirect (HTTP {status}); check the base URL.", status
            )
        if status in (401, 403):
            raise IntegrationError(
                f"Authentication failed (HTTP {status}); check the username, token and permissions.", status
            )
        if status >= 400:
            detail = _error_detail(data)
            msg = f"The integration server rejected the request (HTTP {status})"
            raise IntegrationError(f"{msg}: {detail}" if detail else f"{msg}.", status)
        if body and data is None:
            raise IntegrationError("The integration server returned a response that is not JSON; check the base URL.")
        return data
