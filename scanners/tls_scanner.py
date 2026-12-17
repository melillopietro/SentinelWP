"""
TLS/SSL Scanner - certificate and protocol validation
"""
import ssl
import socket
import warnings
from datetime import datetime, timezone
from urllib.parse import urlparse
from scanners.base import BaseScanner
from scanners.safe_http import guarded_create_connection  # validates the IP at connect time
from core.models import Severity

# Network errors that mean "the target did not answer" (circuit breaker);
# ssl.SSLError is the normal outcome of probing an unsupported protocol.
_UNREACHABLE_ERRORS = (socket.timeout, TimeoutError, ConnectionRefusedError, ConnectionResetError)


class TLSScanner(BaseScanner):
    def scan(self) -> list:
        parsed = urlparse(self.target_url)
        hostname = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        if parsed.scheme != "https":
            # Check if HTTPS is available
            self._add_finding(
                category="encryption",
                title="Site Not Using HTTPS",
                description="The target URL uses HTTP instead of HTTPS. All traffic is unencrypted.",
                severity=Severity.CRITICAL,
                confidence=0.95,
                remediation="Configure TLS/SSL certificate and redirect all HTTP traffic to HTTPS.",
            )
            # Try HTTPS anyway
            port = 443

        self._summary = _new_summary(hostname, port)
        if self.target_unavailable() is None:
            self._check_certificate(hostname, port)
        if self.target_unavailable() is None:
            self._check_protocols(hostname, port)
        self._emit_summary()
        return self.findings

    def _emit_summary(self) -> None:
        """INFO finding with what was verified, so a clean result is visible
        (and checkable) instead of looking like a check that did not run."""
        cert = (getattr(self, "_summary", None) or {}).get("certificate")
        if not cert:
            return
        legacy = self._summary["legacy_protocols"]
        parts = [
            f"Negotiated {cert.get('protocol') or 'TLS'} ({cert.get('cipher') or 'cipher unknown'}).",
            f"Certificate for {cert.get('subject') or self._summary['hostname']} issued by "
            f"{cert.get('issuer') or 'unknown CA'}, valid until {cert.get('not_after')} "
            f"({cert.get('days_left')} days left).",
        ]
        if legacy:
            parts.append("Legacy protocols: " + ", ".join(f"{k} {v}" for k, v in legacy.items()) + ".")
        self._add_finding(
            category="encryption",
            title="TLS Configuration Summary",
            description=" ".join(parts),
            severity=Severity.INFO,
            confidence=0.95,
            remediation="No action needed for the items listed as refused; keep certificates renewing automatically.",
            raw_data={"tls": cert, "legacy_protocols": dict(legacy)},
        )

    def _note_socket_error(self, hostname: str, port: int, exc: BaseException) -> None:
        if isinstance(exc, _UNREACHABLE_ERRORS):
            self.note_target_failure(f"tls://{hostname}:{port}", exc)

    def _summary_for(self, hostname: str, port: int) -> dict:
        """The run's TLS summary (created on first use: helpers may be called alone)."""
        if getattr(self, "_summary", None) is None:
            self._summary = _new_summary(hostname, port)
        return self._summary

    def _check_certificate(self, hostname: str, port: int):
        summary = self._summary_for(hostname, port)
        try:
            ctx = ssl.create_default_context()
            with guarded_create_connection(hostname, port, 10) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    self.note_target_response(0)
                    cert = ssock.getpeercert()
                    if cert:
                        summary["certificate"] = _certificate_summary(cert, ssock)
                        # Check expiry
                        not_after = cert.get("notAfter")
                        if not_after:
                            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            days_left = (expiry - datetime.now(timezone.utc)).days
                            if days_left < 0:
                                self._add_finding(
                                    category="encryption",
                                    title="SSL Certificate Expired",
                                    description=f"Certificate expired {abs(days_left)} days ago ({not_after}).",
                                    severity=Severity.CRITICAL,
                                    confidence=0.99,
                                    remediation="Renew the SSL/TLS certificate immediately.",
                                    raw_data={"expiry": not_after, "days_left": days_left}
                                )
                            elif days_left < 30:
                                self._add_finding(
                                    category="encryption",
                                    title="SSL Certificate Expiring Soon",
                                    description=f"Certificate expires in {days_left} days ({not_after}).",
                                    severity=Severity.MEDIUM,
                                    confidence=0.9,
                                    remediation="Renew the certificate before expiration.",
                                    raw_data={"expiry": not_after, "days_left": days_left}
                                )
        except ssl.SSLCertVerificationError as e:
            self._add_finding(
                category="encryption",
                title="SSL Certificate Verification Failed",
                description=f"Certificate verification error: {str(e)[:200]}",
                severity=Severity.HIGH,
                confidence=0.9,
                remediation="Fix the certificate chain, ensure it is signed by a trusted CA.",
            )
        except (socket.timeout, socket.error, OSError) as exc:
            self._note_socket_error(hostname, port, exc)

    def _check_protocols(self, hostname: str, port: int):
        """Check for deprecated TLS versions.

        SCAN-GAP-004: The deprecated ssl.PROTOCOL_TLSv1 / ssl.PROTOCOL_TLSv1_1 constants
        are replaced with ssl.TLSVersion-based minimum/maximum version constraints where
        available (Python 3.7+). This eliminates deprecation warnings on Python 3.14.

        Approach: create an SSLContext that explicitly constrains the negotiated TLS version
        to the target legacy version. If the handshake succeeds, the server supports that
        deprecated protocol and a finding is emitted.
        """
        legacy = self._summary_for(hostname, port)["legacy_protocols"]
        deprecated_versions = [
            ("TLSv1.0", ssl.TLSVersion.TLSv1 if hasattr(ssl.TLSVersion, "TLSv1") else None),
            ("TLSv1.1", ssl.TLSVersion.TLSv1_1 if hasattr(ssl.TLSVersion, "TLSv1_1") else None),
        ]

        for name, tls_version in deprecated_versions:
            if self.target_unavailable() is not None:
                return
            if tls_version is None:
                # TLSVersion enum value not available on this Python build (already removed).
                # Attempt legacy PROTOCOL_* fallback for older Python versions.
                legacy_proto = getattr(ssl, f"PROTOCOL_{name.replace('.', 'v').replace('v1v', 'v1_')}", None)
                if legacy_proto is None:
                    continue
                try:
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore", DeprecationWarning)
                        ctx = ssl.SSLContext(legacy_proto)  # type: ignore[arg-type]
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    with guarded_create_connection(hostname, port, 5) as sock:
                        with ctx.wrap_socket(sock) as _:
                            self._emit_deprecated_protocol_finding(name)
                except (ssl.SSLError, socket.error, OSError) as exc:
                    self._note_socket_error(hostname, port, exc)
                continue

            # Modern path: use TLSVersion min/max constraints. OpenSSL 3+ refuses
            # TLS 1.0/1.1 at the default security level on the *client* side
            # (NO_PROTOCOLS_AVAILABLE), which would make every server look safe:
            # lower the level for this probe only.
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                try:
                    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
                except (ssl.SSLError, AttributeError):
                    pass
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    ctx.minimum_version = tls_version
                    ctx.maximum_version = tls_version
                with guarded_create_connection(hostname, port, 5) as sock:
                    with ctx.wrap_socket(sock, server_hostname=hostname) as _:
                        legacy[name] = "accepted"
                        self._emit_deprecated_protocol_finding(name)
            except ssl.SSLError as exc:
                legacy[name] = _legacy_outcome(exc)
            except (socket.error, OSError) as exc:
                legacy[name] = "not tested (network error)"
                self._note_socket_error(hostname, port, exc)

    def _emit_deprecated_protocol_finding(self, protocol_name: str):
        """Emit a finding for a confirmed deprecated TLS protocol."""
        self._add_finding(
            category="encryption",
            title=f"Deprecated Protocol Supported: {protocol_name}",
            description=(
                f"The server accepts connections using {protocol_name}, "
                f"which is deprecated and insecure (RFC 8996)."
            ),
            severity=Severity.HIGH,
            confidence=0.9,
            remediation=f"Disable {protocol_name} in your web server TLS configuration. Only allow TLS 1.2+.",
            reference="https://datatracker.ietf.org/doc/html/rfc8996"
        )


# OpenSSL reasons raised by the *client* before anything reaches the server.
_CLIENT_SIDE_REASONS = {"NO_PROTOCOLS_AVAILABLE", "UNSUPPORTED_PROTOCOL", "NO_CIPHERS_AVAILABLE"}


def _new_summary(hostname: str, port: int) -> dict:
    return {"hostname": hostname, "port": port, "certificate": None, "legacy_protocols": {}}


def _legacy_outcome(exc: ssl.SSLError) -> str:
    reason = (getattr(exc, "reason", None) or "").upper()
    if reason in _CLIENT_SIDE_REASONS:
        return "not tested (not supported by the scanner's TLS library)"
    return "refused"


def _name_field(entries) -> str:
    """'CN=…, O=…' from getpeercert()'s nested ((key, value),) tuples."""
    flat = dict(item for rdn in (entries or ()) for item in rdn)
    for key in ("commonName", "organizationName"):
        if flat.get(key):
            org = flat.get("organizationName")
            return flat[key] if key == "organizationName" or not org else f"{flat[key]} ({org})"
    return ""


def _certificate_summary(cert: dict, ssock) -> dict:
    not_after = cert.get("notAfter")
    days_left = None
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (expiry - datetime.now(timezone.utc)).days
            not_after = expiry.strftime("%Y-%m-%d")
        except ValueError:
            pass
    try:
        cipher = ssock.cipher()[0]
    except Exception:
        cipher = None
    try:
        protocol = ssock.version()
    except Exception:
        protocol = None
    return {
        "subject": _name_field(cert.get("subject")),
        "issuer": _name_field(cert.get("issuer")),
        "not_after": not_after,
        "days_left": days_left,
        "protocol": protocol,
        "cipher": cipher,
        "san_count": len(cert.get("subjectAltName") or ()),
    }
