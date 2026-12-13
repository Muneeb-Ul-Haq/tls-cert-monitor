import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tls_cert_monitor import cli  # noqa: E402
from tls_cert_monitor.checker import (  # noqa: E402
    _connect_via_proxy,
    _proxy_for,
    check_domain,
    decode_der_certificate,
    evaluate_certificate,
    has_failures,
    hostname_matches,
    parse_cert_date,
    parse_config_text,
    parse_domain_entry,
    status_for_days,
)

NOW = datetime(2026, 12, 13, tzinfo=timezone.utc)


def fixture_cert(days_left=90, sans=("example.com", "www.example.com"), start_days_ago=10):
    """Build a getpeercert-style dict relative to NOW."""
    fmt = "%b %d %H:%M:%S %Y GMT"
    return {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "Example CA"),), (("commonName", "Example CA R3"),)),
        "subjectAltName": tuple(("DNS", name) for name in sans),
        "notBefore": (NOW - timedelta(days=start_days_ago)).strftime(fmt),
        "notAfter": (NOW + timedelta(days=days_left)).strftime(fmt),
    }


class TestStatusThresholds(unittest.TestCase):
    def test_thresholds_are_exclusive(self):
        self.assertEqual(status_for_days(90, 30, 7), "ok")
        self.assertEqual(status_for_days(30, 30, 7), "ok")
        self.assertEqual(status_for_days(29, 30, 7), "warning")
        self.assertEqual(status_for_days(7, 30, 7), "warning")
        self.assertEqual(status_for_days(6, 30, 7), "critical")
        self.assertEqual(status_for_days(0, 30, 7), "critical")
        self.assertEqual(status_for_days(-1, 30, 7), "expired")

    def test_custom_thresholds(self):
        self.assertEqual(status_for_days(45, 60, 14), "warning")
        self.assertEqual(status_for_days(10, 60, 14), "critical")


class TestEvaluateCertificate(unittest.TestCase):
    def test_healthy_cert(self):
        r = evaluate_certificate("example.com", 443, fixture_cert(90), now=NOW)
        self.assertEqual(r.status, "ok")
        self.assertEqual(r.days_remaining, 90)
        self.assertEqual(r.issuer, "Example CA")
        self.assertEqual(r.subject, "example.com")
        self.assertTrue(r.hostname_matches)
        self.assertIsNone(r.error)

    def test_expiry_math_partial_day_floors(self):
        cert = fixture_cert(10)
        later = NOW + timedelta(hours=12)
        r = evaluate_certificate("example.com", 443, cert, now=later)
        self.assertEqual(r.days_remaining, 9)

    def test_warning_critical_expired(self):
        self.assertEqual(
            evaluate_certificate("example.com", 443, fixture_cert(20), now=NOW).status,
            "warning")
        self.assertEqual(
            evaluate_certificate("example.com", 443, fixture_cert(3), now=NOW).status,
            "critical")
        self.assertEqual(
            evaluate_certificate("example.com", 443, fixture_cert(-2), now=NOW).status,
            "expired")

    def test_not_yet_valid_is_critical(self):
        cert = fixture_cert(90, start_days_ago=-5)
        r = evaluate_certificate("example.com", 443, cert, now=NOW)
        self.assertEqual(r.status, "critical")
        self.assertIn("not yet valid", r.error)

    def test_hostname_mismatch_is_critical(self):
        r = evaluate_certificate("other.example.net", 443, fixture_cert(90), now=NOW)
        self.assertFalse(r.hostname_matches)
        self.assertEqual(r.status, "critical")

    def test_unparseable_dates_become_error(self):
        r = evaluate_certificate("example.com", 443, {"notAfter": "soon"}, now=NOW)
        self.assertEqual(r.status, "error")
        self.assertIsNotNone(r.error)

    def test_parse_cert_date_formats(self):
        self.assertEqual(
            parse_cert_date("Jun  1 12:00:00 2027 GMT"),
            datetime(2027, 6, 1, 12, tzinfo=timezone.utc))
        self.assertEqual(
            parse_cert_date("2027-06-01T12:00:00Z"),
            datetime(2027, 6, 1, 12, tzinfo=timezone.utc))


class TestHostnameMatches(unittest.TestCase):
    def test_exact_and_case_insensitive(self):
        self.assertTrue(hostname_matches("Example.COM", ["example.com"]))
        self.assertFalse(hostname_matches("example.com", ["other.com"]))

    def test_wildcard_matches_one_label_only(self):
        sans = ["*.example.com"]
        self.assertTrue(hostname_matches("api.example.com", sans))
        self.assertFalse(hostname_matches("example.com", sans))
        self.assertFalse(hostname_matches("a.b.example.com", sans))
        self.assertFalse(hostname_matches("badexample.com", sans))


class TestConfigParsing(unittest.TestCase):
    def test_text_config_comments_and_ports(self):
        text = "# production\nExample.com\napi.example.com:8443\n\n  # staging\nstaging.example.com # inline\n"
        self.assertEqual(parse_config_text(text), [
            ("example.com", 443),
            ("api.example.com", 8443),
            ("staging.example.com", 443),
        ])

    def test_json_config_forms(self):
        self.assertEqual(
            parse_config_text('["example.com", {"domain": "api.example.com", "port": 8443}]'),
            [("example.com", 443), ("api.example.com", 8443)])
        self.assertEqual(
            parse_config_text('{"domains": [{"host": "example.com"}]}'),
            [("example.com", 443)])

    def test_invalid_entries_raise(self):
        for bad in ("example.com:notaport", "example.com:99999", "exa mple.com", ""):
            with self.assertRaises(ValueError, msg=bad):
                parse_domain_entry(bad)


class TestCheckDomain(unittest.TestCase):
    def test_mocked_fetch_success(self):
        r = check_domain("example.com", fetcher=lambda d, p, t: fixture_cert(90), now=NOW)
        self.assertEqual(r.status, "ok")

    def test_mocked_fetch_failure_is_error_not_exception(self):
        def boom(domain, port, timeout):
            raise TimeoutError("timed out")
        r = check_domain("example.com", fetcher=boom, now=NOW)
        self.assertEqual(r.status, "error")
        self.assertIn("TimeoutError", r.error)
        self.assertTrue(has_failures([r]))

    def test_empty_cert_is_error(self):
        r = check_domain("example.com", fetcher=lambda d, p, t: {}, now=NOW)
        self.assertEqual(r.status, "error")


class FakeSocket:
    def __init__(self, response):
        self.response = response
        self.sent = b""

    def sendall(self, data):
        self.sent += data

    def recv(self, _size):
        chunk, self.response = self.response, b""
        return chunk


# Self-signed fixture certificate (CN=example.com, SANs example.com/*.example.com),
# generated solely for this test; it protects nothing.
FIXTURE_PEM = """-----BEGIN CERTIFICATE-----
MIIDXjCCAkagAwIBAgIUECsyde9shiylctmp21MLVYgHv8gwDQYJKoZIhvcNAQEL
BQAwKzEUMBIGA1UEAwwLZXhhbXBsZS5jb20xEzARBgNVBAoMCkZpeHR1cmUgQ0Ew
HhcNMjYxMjEzMDYxMDA0WhcNMjcxMjEzMDYxMDA0WjArMRQwEgYDVQQDDAtleGFt
cGxlLmNvbTETMBEGA1UECgwKRml4dHVyZSBDQTCCASIwDQYJKoZIhvcNAQEBBQAD
ggEPADCCAQoCggEBAKxNzEq/P8INtz7oiLgUxFbkuCJ1OoLaQ4zYPT09teEs/gKm
0b0ewV26nm0mHNxG2ppN4N7QT/0PQKi3SzaOv8JX2EQnj0DNWSlAT1JWcERCh9t1
czhZcNrd4csKfQBK59DabbL7X5GQh9brEprP9TqYNb5d1dks2xWwYlE/1sUUUEtS
AOpyxjgdPC+bV3tbhRFlvPpqB5uYHkWvCVShvQeSw1KkP5rSHtFaZ+vRkaLhUDNP
S4Ag+i9iLZnZyoHkGEYdeYAhghSAEy8ydf4kHmJ6Io62Ni3TyyVdrE6QUWX9oX5b
gZQayGRjzp9myuoqrbXgkn5uOilKoO3wr5GOaf0CAwEAAaN6MHgwHQYDVR0OBBYE
FBbq7rzdPmgsVYOWKVA3Tz/+sg3AMB8GA1UdIwQYMBaAFBbq7rzdPmgsVYOWKVA3
Tz/+sg3AMA8GA1UdEwEB/wQFMAMBAf8wJQYDVR0RBB4wHIILZXhhbXBsZS5jb22C
DSouZXhhbXBsZS5jb20wDQYJKoZIhvcNAQELBQADggEBADx4eAs3RBs5Euvyzh4i
O98Aqs6j9nANOxV7RWcbZji4W3WxeXWB6ADuReXUVTcm1JAAKxAxVCfJUDoOwXYo
Vzj4uqZi+y5UsCySwjHFSTsFl48k8InMe/LG9rGSxwabuu/FlbhsWUa7Ozgv+UY7
untmzFB9C7UvicuYsGTGOw2BeVT59Tf3T8MuMKK7aUnTdNoB1vbwmidFHS+M+3t3
Dys7ZW9kx9isa67BnwXuWGaLkPxnGzyeQp9Kgbd5U2YIvNkOR2WgfMFtT6hV8I5d
FivRaTs/toiW6j8fWk+4Nyx/JsKMlZ/oVTWCs/rtMSMe+Ru/voZJR6/OZxERa1zc
Pss=
-----END CERTIFICATE-----
"""


class TestDecodeDer(unittest.TestCase):
    def test_decode_real_certificate_bytes(self):
        import ssl as ssl_module
        der = ssl_module.PEM_cert_to_DER_cert(FIXTURE_PEM)
        cert = decode_der_certificate(der)
        result = evaluate_certificate(
            "api.example.com", 443, cert,
            now=datetime(2026, 12, 20, tzinfo=timezone.utc))
        self.assertEqual(result.subject, "example.com")
        self.assertEqual(result.issuer, "Fixture CA")
        self.assertEqual(result.sans, ["example.com", "*.example.com"])
        self.assertTrue(result.hostname_matches)  # via wildcard SAN
        self.assertEqual(result.status, "ok")


class TestProxySupport(unittest.TestCase):
    def test_proxy_env_and_no_proxy(self):
        env = {"HTTPS_PROXY": "http://proxy.example.com:3128", "NO_PROXY": "internal.example.com"}
        with mock.patch.dict("os.environ", env, clear=True):
            self.assertEqual(_proxy_for("example.com"), ("proxy.example.com", 3128))
            self.assertIsNone(_proxy_for("app.internal.example.com"))
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertIsNone(_proxy_for("example.com"))

    def test_connect_tunnel_success_and_failure(self):
        sock = FakeSocket(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        _connect_via_proxy(sock, "example.com", 443)
        self.assertIn(b"CONNECT example.com:443", sock.sent)
        with self.assertRaises(ConnectionError):
            _connect_via_proxy(
                FakeSocket(b"HTTP/1.1 403 Forbidden\r\n\r\n"), "example.com", 443)


class TestCli(unittest.TestCase):
    def test_exit_code_and_json_output(self):
        good = evaluate_certificate("example.com", 443, fixture_cert(90), now=NOW)
        bad = evaluate_certificate("example.com", 443, fixture_cert(2), now=NOW)
        with mock.patch.object(cli, "check_domains", return_value=[good]):
            self.assertEqual(cli.main(["check", "example.com"]), 0)
        with mock.patch.object(cli, "check_domains", return_value=[good, bad]):
            self.assertEqual(cli.main(["check", "--format", "json", "example.com"]), 1)

    def test_no_domains_is_usage_error(self):
        self.assertEqual(cli.main(["check"]), 2)

    def test_result_serialises_to_json(self):
        r = evaluate_certificate("example.com", 443, fixture_cert(90), now=NOW)
        data = json.loads(json.dumps(r.to_dict()))
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["sans"], ["example.com", "www.example.com"])


if __name__ == "__main__":
    unittest.main()
