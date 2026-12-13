"""Core logic for tls-cert-monitor.

The network fetch is deliberately separated from certificate evaluation so
the status/expiry/hostname logic can be unit-tested offline with fixture
certificate dictionaries in the shape returned by ``ssl.SSLSocket.getpeercert()``.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import tempfile
from urllib.parse import urlparse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Optional

DEFAULT_PORT = 443
DEFAULT_WARN_DAYS = 30
DEFAULT_CRITICAL_DAYS = 7
DEFAULT_TIMEOUT = 5.0

STATUS_OK = "ok"
STATUS_WARNING = "warning"
STATUS_CRITICAL = "critical"
STATUS_EXPIRED = "expired"
STATUS_ERROR = "error"

#: Statuses that should make a cron/CI run fail.
FAILING_STATUSES = frozenset({STATUS_CRITICAL, STATUS_EXPIRED, STATUS_ERROR})


@dataclass
class CertResult:
    """Result of checking one domain."""

    domain: str
    port: int = DEFAULT_PORT
    status: str = STATUS_ERROR
    days_remaining: Optional[int] = None
    not_before: Optional[str] = None  # ISO 8601, UTC
    not_after: Optional[str] = None  # ISO 8601, UTC
    issuer: Optional[str] = None
    subject: Optional[str] = None
    sans: list = field(default_factory=list)
    hostname_matches: Optional[bool] = None
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------
# Config parsing
# --------------------------------------------------------------------------

def parse_domain_entry(entry) -> tuple:
    """Parse one domain entry into ``(domain, port)``.

    Accepts ``"example.com"``, ``"example.com:8443"``, or a mapping like
    ``{"domain": "example.com", "port": 8443}`` (``host`` also accepted).
    Raises ``ValueError`` for anything malformed.
    """
    if isinstance(entry, dict):
        domain = entry.get("domain") or entry.get("host")
        port = entry.get("port", DEFAULT_PORT)
        if not domain:
            raise ValueError(f"config entry missing 'domain': {entry!r}")
    elif isinstance(entry, str):
        text = entry.strip()
        if not text:
            raise ValueError("empty domain entry")
        if ":" in text:
            domain, _, port_text = text.rpartition(":")
            try:
                port = int(port_text)
            except ValueError:
                raise ValueError(f"invalid port in entry: {entry!r}") from None
        else:
            domain, port = text, DEFAULT_PORT
    else:
        raise ValueError(f"unsupported config entry: {entry!r}")

    domain = str(domain).strip().rstrip(".").lower()
    if not domain or " " in domain or "/" in domain:
        raise ValueError(f"invalid domain: {domain!r}")
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range for {domain}: {port}")
    return domain, port


def parse_config_text(text: str) -> list:
    """Parse config contents (JSON or one-domain-per-line) into [(domain, port)]."""
    stripped = text.strip()
    if not stripped:
        return []
    if stripped[0] in "[{":
        data = json.loads(stripped)
        if isinstance(data, dict):
            data = data.get("domains", [])
        if not isinstance(data, list):
            raise ValueError("JSON config must be a list or {'domains': [...]}")
        return [parse_domain_entry(item) for item in data]
    entries = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            entries.append(parse_domain_entry(line))
    return entries


def load_config(path) -> list:
    """Load [(domain, port)] from a JSON or plain-text config file."""
    return parse_config_text(Path(path).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------
# Certificate evaluation (offline-testable)
# --------------------------------------------------------------------------

def parse_cert_date(value: str) -> datetime:
    """Parse an ssl ``getpeercert`` date ('Jun  1 12:00:00 2027 GMT') or ISO 8601."""
    text = " ".join(value.strip().split())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _rdn_value(rdns, key: str) -> Optional[str]:
    """Extract e.g. commonName/organizationName from getpeercert RDN tuples."""
    for rdn in rdns or ():
        for name, value in rdn:
            if name == key:
                return value
    return None


def extract_sans(cert: dict) -> list:
    """Return DNS subjectAltNames from a getpeercert-style dict."""
    return [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]


def hostname_matches(hostname: str, sans: Iterable[str]) -> bool:
    """True if hostname matches any SAN, honouring single-label wildcards.

    ``*.example.com`` matches ``api.example.com`` but not ``example.com``
    or ``a.b.example.com`` (per RFC 6125).
    """
    host = hostname.rstrip(".").lower()
    for san in sans:
        pattern = san.rstrip(".").lower()
        if pattern == host:
            return True
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            if host.endswith(suffix):
                leftmost = host[: -len(suffix)]
                if leftmost and "." not in leftmost:
                    return True
    return False


def status_for_days(days_remaining: int, warn_days: int, critical_days: int) -> str:
    """Map days-until-expiry to a status. Thresholds are exclusive upper bounds:
    warning when fewer than ``warn_days`` remain, critical when fewer than
    ``critical_days`` remain, expired once the expiry date has passed."""
    if days_remaining < 0:
        return STATUS_EXPIRED
    if days_remaining < critical_days:
        return STATUS_CRITICAL
    if days_remaining < warn_days:
        return STATUS_WARNING
    return STATUS_OK


def evaluate_certificate(
    domain: str,
    port: int,
    cert: dict,
    warn_days: int = DEFAULT_WARN_DAYS,
    critical_days: int = DEFAULT_CRITICAL_DAYS,
    now: Optional[datetime] = None,
) -> CertResult:
    """Evaluate a getpeercert-style dict for ``domain``. Pure/offline."""
    now = now or datetime.now(timezone.utc)
    result = CertResult(domain=domain, port=port)
    try:
        not_before = parse_cert_date(cert["notBefore"])
        not_after = parse_cert_date(cert["notAfter"])
    except (KeyError, ValueError) as exc:
        result.error = f"could not parse certificate dates: {exc}"
        return result

    result.not_before = not_before.isoformat()
    result.not_after = not_after.isoformat()
    result.issuer = _rdn_value(cert.get("issuer"), "organizationName") or _rdn_value(
        cert.get("issuer"), "commonName"
    )
    result.subject = _rdn_value(cert.get("subject"), "commonName")
    result.sans = extract_sans(cert)
    # Fall back to the subject CN only when the cert carries no SANs (legacy).
    names = result.sans or ([result.subject] if result.subject else [])
    result.hostname_matches = hostname_matches(domain, names)
    result.days_remaining = int((not_after - now).total_seconds() // 86400)
    result.status = status_for_days(result.days_remaining, warn_days, critical_days)
    if not_before > now:
        result.status = STATUS_CRITICAL
        result.error = "certificate is not yet valid"
    elif not result.hostname_matches:
        # A cert for the wrong name breaks clients just as surely as expiry.
        if result.status == STATUS_OK:
            result.status = STATUS_CRITICAL
        result.error = "hostname does not match certificate SANs"
    return result


# --------------------------------------------------------------------------
# Network fetch + orchestration
# --------------------------------------------------------------------------

def _proxy_for(domain: str):
    """Return (proxy_host, proxy_port) from HTTPS_PROXY env, or None.

    Honours NO_PROXY suffix matching. Proxy authentication is not supported.
    """
    proxy_url = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if not proxy_url:
        return None
    no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    for suffix in (s.strip().lstrip(".").lower() for s in no_proxy.split(",")):
        if suffix and (domain == suffix or domain.endswith("." + suffix)):
            return None
    parsed = urlparse(proxy_url if "://" in proxy_url else f"http://{proxy_url}")
    if not parsed.hostname:
        return None
    return parsed.hostname, parsed.port or 8080


def _connect_via_proxy(sock, domain: str, port: int) -> None:
    """Open an HTTP CONNECT tunnel on an already-connected proxy socket."""
    request = (
        f"CONNECT {domain}:{port} HTTP/1.1\r\n"
        f"Host: {domain}:{port}\r\n"
        "Proxy-Connection: close\r\n\r\n"
    )
    sock.sendall(request.encode("ascii"))
    response = b""
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response += chunk
        if len(response) > 65536:
            break
    status_line = response.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    if " 200" not in status_line:
        raise ConnectionError(f"proxy CONNECT failed: {status_line}")


def _open_connection(domain: str, port: int, timeout: float):
    proxy = _proxy_for(domain)
    if proxy is None:
        return socket.create_connection((domain, port), timeout=timeout)
    sock = socket.create_connection(proxy, timeout=timeout)
    try:
        _connect_via_proxy(sock, domain, port)
    except Exception:
        sock.close()
        raise
    return sock


def decode_der_certificate(der: bytes) -> dict:
    """Decode DER certificate bytes into a getpeercert-style dict.

    With ``CERT_NONE``, ``getpeercert()`` returns ``{}``, so the binary form
    is decoded via CPython's ``ssl._ssl._test_decode_cert`` (the same decoder
    the stdlib test-suite uses). Raises ``RuntimeError`` if unavailable.
    """
    try:
        from ssl import _ssl
    except ImportError as exc:  # pragma: no cover - CPython always ships _ssl
        raise RuntimeError("ssl._ssl is unavailable on this Python build") from exc
    pem = ssl.DER_cert_to_PEM_cert(der)
    tmp = tempfile.NamedTemporaryFile(
        "w", suffix=".pem", delete=False, encoding="ascii")
    try:
        tmp.write(pem)
        tmp.close()
        return _ssl._test_decode_cert(tmp.name)
    finally:
        tmp.close()
        os.unlink(tmp.name)


def fetch_certificate(domain: str, port: int = DEFAULT_PORT, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Connect to ``domain:port`` and return the peer certificate dict.

    Chain/hostname verification is intentionally disabled here so that an
    expired or mismatched certificate can still be inspected and reported
    (a verifying handshake would abort before we could read the dates).
    Expiry and hostname are then checked explicitly in
    :func:`evaluate_certificate`. This tool does not validate chain trust
    or revocation — see README limitations.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with _open_connection(domain, port, timeout) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        return {}
    return decode_der_certificate(der)


def check_domain(
    domain: str,
    port: int = DEFAULT_PORT,
    warn_days: int = DEFAULT_WARN_DAYS,
    critical_days: int = DEFAULT_CRITICAL_DAYS,
    timeout: float = DEFAULT_TIMEOUT,
    fetcher: Callable = fetch_certificate,
    now: Optional[datetime] = None,
) -> CertResult:
    """Check one domain; network/parse failures become an 'error' result."""
    try:
        cert = fetcher(domain, port, timeout)
    except Exception as exc:  # DNS, TCP, TLS, timeout — report, don't crash
        return CertResult(domain=domain, port=port, status=STATUS_ERROR,
                          error=f"{type(exc).__name__}: {exc}")
    if not cert:
        return CertResult(domain=domain, port=port, status=STATUS_ERROR,
                          error="server presented no certificate")
    return evaluate_certificate(domain, port, cert, warn_days, critical_days, now=now)


def check_domains(entries, **kwargs) -> list:
    """Check an iterable of (domain, port) pairs sequentially."""
    return [check_domain(domain, port, **kwargs) for domain, port in entries]


def has_failures(results: Iterable[CertResult]) -> bool:
    """True if any result should fail a cron/CI run."""
    return any(r.status in FAILING_STATUSES for r in results)
