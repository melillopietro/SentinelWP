"""
SSRF-safe HTTP transport for scanners.

is_safe_target_url() validates a hostname by resolving it, but a plain
requests.Session resolves it again when it connects. A DNS-rebinding target
can answer the first lookup with a public IP and the second with
169.254.169.254 or a private address (TOCTOU).

This module closes that gap by validating the address at the moment the
socket is opened: the connection classes below resolve the host themselves,
refuse the whole host if any address is blocked, and connect to a validated
IP. TLS still uses the original hostname for SNI and certificate checks,
because only the socket's destination changes.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import socket
from typing import Iterable, Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NameResolutionError, NewConnectionError
from urllib3.util import connection as urllib3_connection

logger = logging.getLogger("sentinelwp.scanners.safe_http")

_METADATA_V4 = ipaddress.ip_network("169.254.0.0/16")


class BlockedAddressError(OSError):
    """The host resolved to an address the SSRF policy does not allow."""


def _is_metadata(ip) -> bool:
    if isinstance(ip, ipaddress.IPv4Address):
        return ip in _METADATA_V4
    return bool(ip.ipv4_mapped and ip.ipv4_mapped in _METADATA_V4)


def _test_allowlist() -> set:
    """Lab-only allowlist (WSA_TEST_TARGET_ALLOWLIST), never honoured in production."""
    raw = os.getenv("WSA_TEST_TARGET_ALLOWLIST", "")
    env = os.getenv("ENVIRONMENT", os.getenv("WSA_ENV", os.getenv("FLASK_ENV", "development"))).lower()
    if not raw or env in ("production", "prod"):
        return set()
    return {x.strip().lower() for x in raw.split(",") if x.strip()}


def ip_allowed_for_host(host: str, ip) -> bool:
    """Same policy as is_safe_target_url(), applied to one resolved address."""
    from scanners.base import _check_ip_safety

    if _is_metadata(ip):
        return False
    allow = _test_allowlist()
    if allow and host.lower().strip("[]") in allow:
        return True
    return _check_ip_safety(ip)


def resolve_validated(host: str, port: int, policy=None) -> list:
    """
    Resolve host and return its addrinfo entries, all of which passed the SSRF
    policy (ip_allowed_for_host unless another policy(host, ip) is given).
    Raises BlockedAddressError if any address is blocked, so a host that mixes
    public and internal records is refused as a whole.
    """
    allowed = policy or ip_allowed_for_host
    clean = host.strip("[]")
    infos = socket.getaddrinfo(clean, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    if not infos:
        raise socket.gaierror(f"No address records for {clean}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        if not allowed(clean, ip):
            raise BlockedAddressError(f"{clean} resolved to blocked address {ip}")
    return infos


def guarded_create_connection(
    host: str,
    port: int,
    timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
    source_address=None,
    socket_options: Optional[Iterable] = None,
    policy=None,
) -> socket.socket:
    """socket.create_connection() that only ever connects to validated addresses."""
    last_error: Optional[OSError] = None
    for family, socktype, proto, _canon, sockaddr in resolve_validated(host, port, policy):
        ip = sockaddr[0]
        try:
            return urllib3_connection.create_connection(
                (ip, port), timeout, source_address=source_address, socket_options=socket_options
            )
        except OSError as exc:  # try the next validated address
            last_error = exc
    raise last_error or OSError(f"Could not connect to {host}:{port}")


class _GuardedConnectionMixin:
    # Address policy (host, ip) -> bool; None means the scanner policy.
    ip_policy = None

    def _new_conn(self) -> socket.socket:
        try:
            return guarded_create_connection(
                self._dns_host,
                self.port,
                self.timeout,
                source_address=self.source_address,
                socket_options=self.socket_options,
                policy=type(self).ip_policy,
            )
        except BlockedAddressError as exc:
            logger.warning("SSRF guard blocked connection: %s", exc)
            raise NewConnectionError(self, f"Blocked by SSRF policy: {exc}") from exc
        except socket.gaierror as exc:
            raise NameResolutionError(self.host, self, exc) from exc
        except socket.timeout as exc:
            raise ConnectTimeoutError(
                self, f"Connection to {self.host} timed out. (connect timeout={self.timeout})"
            ) from exc
        except OSError as exc:
            raise NewConnectionError(self, f"Failed to establish a new connection: {exc}") from exc


class GuardedHTTPConnection(_GuardedConnectionMixin, HTTPConnection):
    pass


class GuardedHTTPSConnection(_GuardedConnectionMixin, HTTPSConnection):
    pass


class GuardedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = GuardedHTTPConnection


class GuardedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = GuardedHTTPSConnection


class GuardedHTTPAdapter(HTTPAdapter):
    """requests adapter whose connections are validated when the socket opens."""

    http_pool_cls = GuardedHTTPConnectionPool
    https_pool_cls = GuardedHTTPSConnectionPool

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": self.http_pool_cls,
            "https": self.https_pool_cls,
        }


class _QuietUnverifiedHTTPSConnectionPool(GuardedHTTPSConnectionPool):
    """HTTPS pool for scanner sessions that deliberately skip certificate
    verification (WSA_SCANNER_TLS_VERIFY=false). urllib3 emits an
    InsecureRequestWarning for every such request, hundreds per scan, which
    drowns the logs; the choice is logged once per process instead (see
    create_scanner_session). Other sessions keep the warning."""

    def _validate_conn(self, conn) -> None:
        # Same as HTTPSConnectionPool._validate_conn without the warning.
        HTTPConnectionPool._validate_conn(self, conn)
        if conn.is_closed:
            conn.connect()


class _UnverifiedScannerHTTPAdapter(GuardedHTTPAdapter):
    https_pool_cls = _QuietUnverifiedHTTPSConnectionPool


_unverified_tls_notice_logged = False


def _log_unverified_tls_once() -> None:
    global _unverified_tls_notice_logged
    if _unverified_tls_notice_logged:
        return
    _unverified_tls_notice_logged = True
    logger.warning(
        "Scanner TLS certificate verification is disabled (WSA_SCANNER_TLS_VERIFY=false, the default) "
        "so that targets with broken certificates can still be assessed; per-request "
        "InsecureRequestWarning messages are suppressed for scanner sessions only."
    )


def create_scanner_session(user_agent: str, verify: bool) -> requests.Session:
    """
    Session for talking to scan targets. Environment proxies are ignored unless
    WSA_SCANNER_USE_ENV_PROXY is set: through a proxy the proxy resolves the
    target, so connect-time address validation cannot apply.
    """
    session = requests.Session()
    if verify:
        adapter = GuardedHTTPAdapter()
    else:
        adapter = _UnverifiedScannerHTTPAdapter()
        _log_unverified_tls_once()
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({"User-Agent": user_agent})
    session.verify = verify
    session.trust_env = os.getenv("WSA_SCANNER_USE_ENV_PROXY", "false").lower() in ("true", "1", "yes")
    if session.trust_env:
        logger.warning(
            "WSA_SCANNER_USE_ENV_PROXY is set: scanner traffic goes through the environment proxy "
            "and connect-time SSRF address validation does not apply to proxied requests."
        )
    return session
