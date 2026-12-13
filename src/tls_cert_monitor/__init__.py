"""tls-cert-monitor: warn before TLS certificates expire."""

from .checker import (
    CertResult,
    check_domain,
    check_domains,
    evaluate_certificate,
    has_failures,
    hostname_matches,
    load_config,
)

__version__ = "0.1.0"

__all__ = [
    "CertResult",
    "check_domain",
    "check_domains",
    "evaluate_certificate",
    "has_failures",
    "hostname_matches",
    "load_config",
    "__version__",
]
