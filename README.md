# tls-cert-monitor

Check TLS certificates for a list of domains and get warned **before** they
expire — expired certificates are one of the most common, and most avoidable,
causes of production outages.

Pure Python 3.10+ standard library (`ssl` / `socket`). No dependencies.

## Features

- Checks any number of domains from a config file or CLI arguments, with
  optional non-443 ports (`api.example.com:8443`)
- Reports issuer, subject, SANs, validity window, and days remaining
- Statuses: `ok`, `warning` (default: < 30 days left), `critical`
  (default: < 7 days), `expired`, `error`
- Hostname-vs-SAN matching, including single-label wildcards
  (`*.example.com` matches `api.example.com`, not `a.b.example.com`)
- Text table or JSON output; exit code is non-zero when any certificate is
  critical, expired, or unreachable — built for cron / CI alerting
- Per-domain timeout; one failing domain never crashes the run
- Works behind an HTTP proxy via `HTTPS_PROXY` / `NO_PROXY`
  (CONNECT tunnelling; proxy authentication is not supported)
- Offline-testable core: certificate evaluation is separated from the
  network fetch, so logic is unit-tested with fixture certificates

## Quickstart

```bash
git clone https://github.com/Muneeb-Ul-Haq/tls-cert-monitor.git
cd tls-cert-monitor

# Option A: run from source
PYTHONPATH=src python3 -m tls_cert_monitor check --config examples/domains.txt

# Option B: install
pip install .
tls-cert-monitor check example.com github.com
```

Config file (`examples/domains.txt`) — one domain per line, `#` comments,
optional `:port`. JSON is also accepted: `["example.com", {"domain": "api.example.com", "port": 8443}]`.

```text
example.com
github.com
wikipedia.org
```

### Example output

```text
$ tls-cert-monitor check --config examples/domains.txt
DOMAIN         PORT  STATUS   DAYS LEFT  EXPIRES (UTC)  ISSUER
-------------  ----  -------  ---------  -------------  -----------------
example.com    443   OK       214        2027-07-15     DigiCert Inc
github.com     443   WARNING  18         2026-12-31     Sectigo Limited
wikipedia.org  443   OK       96         2027-03-19     Let's Encrypt

2/3 certificates OK
```

*(Illustrative values showing the output format; actual dates/issuers depend
on when you run it.)*

### Options

```text
--config FILE        config file: JSON list or one domain per line
--format text|json   output format (default: text)
--warn-days N        warn when fewer than N days remain (default: 30)
--critical-days N    critical when fewer than N days remain (default: 7)
--timeout SECONDS    per-domain connection timeout (default: 5)
```

Exit codes: `0` all ok/warning, `1` at least one critical/expired/error,
`2` usage/config error.

## Scheduling

**cron** — daily check, mail on failure:

```cron
0 8 * * *  cd /opt/tls-cert-monitor && PYTHONPATH=src python3 -m tls_cert_monitor check --config domains.txt || echo "TLS certificate problem" | mail -s "cert alert" you@example.com
```

**GitHub Actions** — a scheduled workflow that fails (and notifies you) when
a certificate needs attention:

```yaml
name: TLS certificate check
on:
  schedule:
    - cron: "0 8 * * *"
  workflow_dispatch:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: PYTHONPATH=src python3 -m tls_cert_monitor check --config examples/domains.txt
```

## How it works

For each domain the tool opens a TLS connection (SNI set to the domain),
reads the presented certificate, and evaluates expiry and hostname match
explicitly. Chain verification is intentionally disabled during the fetch —
otherwise an expired or mismatched certificate would abort the handshake
before its dates could be read and reported.

## Limitations

- Does **not** validate chain of trust, revocation (CRL/OCSP), or cipher
  strength — it answers "when does this cert expire, and is it for this
  hostname?", not "is this endpoint fully secure?"
- Checks the certificate presented for the given SNI hostname; other
  virtual hosts on the same IP may present different certificates
- Sequential checks (fine for tens of domains; not a fleet scanner)
- Proxy support is unauthenticated HTTP CONNECT only

## Tests

```bash
python3 -m unittest discover -s tests -v
```

23 tests covering status thresholds, expiry math, SAN/wildcard matching,
config parsing, mocked-fetch error handling, proxy tunnelling, DER
certificate decoding, and CLI exit codes. All offline.

## Roadmap

- [ ] Optional chain-trust verification pass with clear reporting
- [ ] Concurrent checks for large domain lists
- [ ] Webhook/Slack alert output
- [ ] Certificate transparency / issuer-change detection

## License

MIT — see [LICENSE](LICENSE).
