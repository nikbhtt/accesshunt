"""Command line entry point.

Exit codes: 0 no incident at or above --fail-on, 1 at least one, 2 usage or input error.
"""
from __future__ import annotations

import argparse
import gzip
import sys
from pathlib import Path

from . import __version__
from .incidents import SEVERITIES, Allowlist, hunt
from .parser import ParseStats, parse_lines
from .report import to_csv, to_json, to_text


def _open(path: str):
    if path == "-":
        return sys.stdin
    p = Path(path)
    if p.suffix == ".gz":
        return gzip.open(p, "rt", encoding="utf-8", errors="replace")
    return p.open(encoding="utf-8", errors="replace")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="accesshunt", description="Find attack traffic in nginx/Apache access logs.")
    ap.add_argument("logs", nargs="+", help="access log files (.gz ok, '-' for stdin)")
    ap.add_argument("--format", choices=["text", "json", "csv"], default="text")
    ap.add_argument("--out", help="write the report here instead of stdout")
    ap.add_argument("--allowlist", help="file of IPs/CIDRs to ignore, one per line")
    ap.add_argument("--min-severity", choices=SEVERITIES, default="low",
                    help="hide incidents below this severity")
    ap.add_argument("--fail-on", choices=SEVERITIES + ("never",), default="high",
                    help="exit 1 if any incident is at or above this severity")
    ap.add_argument("--scan-min-requests", type=int, default=30)
    ap.add_argument("--login-per-ip", type=int, default=20)
    ap.add_argument("--version", action="version", version=f"accesshunt {__version__}")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    stats = ParseStats()
    entries = []
    try:
        for path in args.logs:
            with _open(path) as fh:
                entries.extend(parse_lines(fh, stats))
        allow = Allowlist(Path(args.allowlist).read_text().splitlines()) if args.allowlist else None
    except (OSError, ValueError) as exc:
        print(f"accesshunt: {exc}", file=sys.stderr)
        return 2
    if stats.lines and not stats.parsed:
        print("accesshunt: no line matched the common/combined log format", file=sys.stderr)
        return 2
    entries.sort(key=lambda e: e.ts)
    incidents = hunt(entries, allow,
                     scanner={"min_requests": args.scan_min_requests},
                     stuffing={"per_ip": args.login_per_ip})
    floor = SEVERITIES.index(args.min_severity)
    shown = [i for i in incidents if SEVERITIES.index(i.severity) >= floor]
    render = {"text": lambda: to_text(shown, stats), "json": lambda: to_json(shown, stats),
              "csv": lambda: to_csv(shown)}[args.format]
    out = render()
    if args.out:
        Path(args.out).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    if args.fail_on == "never":
        return 0
    gate = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(i.severity) >= gate for i in incidents) else 0
