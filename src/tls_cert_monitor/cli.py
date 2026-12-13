"""Command-line interface for tls-cert-monitor."""

from __future__ import annotations

import argparse
import json
import sys

from .checker import (
    DEFAULT_CRITICAL_DAYS,
    DEFAULT_TIMEOUT,
    DEFAULT_WARN_DAYS,
    check_domains,
    has_failures,
    load_config,
    parse_domain_entry,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tls-cert-monitor",
        description="Check TLS certificates for a list of domains and warn before they expire.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="check certificates for the given domains")
    check.add_argument("domains", nargs="*", help="domains to check, optionally host:port")
    check.add_argument("--config", help="config file: JSON list or one domain per line")
    check.add_argument("--format", choices=("text", "json"), default="text")
    check.add_argument("--warn-days", type=int, default=DEFAULT_WARN_DAYS,
                       help=f"warn when fewer than N days remain (default {DEFAULT_WARN_DAYS})")
    check.add_argument("--critical-days", type=int, default=DEFAULT_CRITICAL_DAYS,
                       help=f"critical when fewer than N days remain (default {DEFAULT_CRITICAL_DAYS})")
    check.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                       help=f"per-domain connection timeout in seconds (default {DEFAULT_TIMEOUT})")
    return parser


def render_text(results) -> str:
    headers = ("DOMAIN", "PORT", "STATUS", "DAYS LEFT", "EXPIRES (UTC)", "ISSUER")
    rows = []
    for r in results:
        rows.append((
            r.domain,
            str(r.port),
            r.status.upper(),
            "-" if r.days_remaining is None else str(r.days_remaining),
            (r.not_after or "-")[:10],
            r.issuer or "-",
        ))
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) if rows else len(headers[i])
              for i in range(len(headers))]
    lines = [
        "  ".join(headers[i].ljust(widths[i]) for i in range(len(headers))).rstrip(),
        "  ".join("-" * widths[i] for i in range(len(headers))),
    ]
    lines += ["  ".join(row[i].ljust(widths[i]) for i in range(len(headers))).rstrip()
              for row in rows]
    problems = [r for r in results if r.error]
    if problems:
        lines.append("")
        for r in problems:
            lines.append(f"! {r.domain}:{r.port} [{r.status}] {r.error}")
    ok = sum(1 for r in results if r.status == "ok")
    lines.append("")
    lines.append(f"{ok}/{len(results)} certificates OK")
    return "\n".join(lines)


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command != "check":  # pragma: no cover - argparse enforces this
        return 2
    if args.critical_days > args.warn_days:
        print("error: --critical-days must be <= --warn-days", file=sys.stderr)
        return 2
    try:
        entries = []
        if args.config:
            entries.extend(load_config(args.config))
        entries.extend(parse_domain_entry(d) for d in args.domains)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not entries:
        print("error: no domains given (pass domains or --config)", file=sys.stderr)
        return 2

    results = check_domains(
        entries,
        warn_days=args.warn_days,
        critical_days=args.critical_days,
        timeout=args.timeout,
    )
    if args.format == "json":
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        print(render_text(results))
    return 1 if has_failures(results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
