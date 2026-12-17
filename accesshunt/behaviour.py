"""Behavioural detectors: patterns only visible across many requests."""
from __future__ import annotations

import re
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .parser import Entry

LOGIN_PATH = re.compile(r"/(?:login|signin|sign-in|auth|session|wp-login\.php|api/(?:v\d+/)?(?:login|token|auth))\b")


@dataclass
class Finding:
    category: str
    key: str                       # usually the client IP, or "site" for site-wide findings
    first: datetime
    last: datetime
    count: int
    detail: str
    evidence: list[Entry] = field(default_factory=list)
    successful: int = 0            # login attempts the server accepted


def _windows(entries: list[Entry], window: timedelta):
    """Yield (start, end) index pairs of the densest sliding window per position."""
    j = 0
    for i in range(len(entries)):
        while entries[i].ts - entries[j].ts > window:
            j += 1
        yield j, i


def scanners(entries: list[Entry], window_min: int = 10, min_requests: int = 30,
             min_error_share: float = 0.6, min_distinct_paths: int = 20) -> list[Finding]:
    """IPs that request many distinct paths and mostly get 404/403 back: content discovery."""
    by_ip: dict[str, list[Entry]] = defaultdict(list)
    for e in entries:
        by_ip[e.ip].append(e)
    out = []
    win = timedelta(minutes=window_min)
    for ip, es in by_ip.items():
        es.sort(key=lambda e: e.ts)
        best = None
        for j, i in _windows(es, win):
            chunk = es[j:i + 1]
            if len(chunk) < min_requests:
                continue
            errors = sum(1 for e in chunk if e.status in (400, 401, 403, 404, 405))
            paths = {e.path for e in chunk}
            if errors / len(chunk) >= min_error_share and len(paths) >= min_distinct_paths:
                if best is None or len(chunk) > len(best[0]):
                    best = (chunk, errors, len(paths))
        if best:
            chunk, errors, n_paths = best
            out.append(Finding(
                "scanner", ip, chunk[0].ts, chunk[-1].ts, len(chunk),
                f"{len(chunk)} requests to {n_paths} distinct paths in {window_min} min, "
                f"{errors / len(chunk):.0%} errors",
                [e for e in chunk if e.status >= 400][:5],
            ))
    return out


def credential_stuffing(entries: list[Entry], window_min: int = 5, per_ip: int = 20,
                        distributed_ips: int = 10, distributed_attempts: int = 50) -> list[Finding]:
    """Login POST bursts. Two shapes:
    - one IP posting to a login endpoint at least `per_ip` times in the window;
    - many IPs (>= distributed_ips) with few attempts each, together >= distributed_attempts
      failed attempts in the window (a botnet spreading attempts to dodge per-IP limits).
    """
    logins = sorted((e for e in entries if e.method == "POST" and LOGIN_PATH.search(e.path)),
                    key=lambda e: e.ts)
    win = timedelta(minutes=window_min)
    out: list[Finding] = []
    flagged: set[str] = set()
    by_ip: dict[str, list[Entry]] = defaultdict(list)
    for e in logins:
        by_ip[e.ip].append(e)
    for ip, es in by_ip.items():
        peak = max(i - j + 1 for j, i in _windows(es, win))
        if peak < per_ip:
            continue
        fails = sum(1 for e in es if e.status in (401, 403, 429))
        ok = sum(1 for e in es if e.status in (200, 302, 303))
        out.append(Finding(
            "credential_stuffing", ip, es[0].ts, es[-1].ts, len(es),
            f"{len(es)} login POSTs ({fails} rejected, {ok} accepted), peak {peak} in {window_min} min",
            ([e for e in es if e.status in (200, 302, 303)] + es)[:5], successful=ok,
        ))
        flagged.add(ip)
    failed = [e for e in logins if e.status in (401, 403) and e.ip not in flagged]
    for j, i in _windows(failed, win):
        chunk = failed[j:i + 1]
        if len(chunk) >= distributed_attempts and len({e.ip for e in chunk}) >= distributed_ips:
            # grow the burst forward until the attempts pause for longer than the window
            k = i
            while k + 1 < len(failed) and failed[k + 1].ts - failed[k].ts <= win:
                k += 1
            burst = failed[j:k + 1]
            ips = {e.ip for e in burst}
            ok = sum(1 for e in logins if e.ip in ips and e.status in (200, 302, 303)
                     and burst[0].ts <= e.ts <= burst[-1].ts + win)
            out.append(Finding(
                "credential_stuffing", "distributed", burst[0].ts, burst[-1].ts, len(burst),
                f"{len(burst)} failed logins from {len(ips)} IPs "
                f"(max {max(sum(1 for e in burst if e.ip == x) for x in ips)} per IP)",
                burst[:5], successful=ok,
            ))
            break
    return out


def error_spikes(entries: list[Entry], min_count: int = 10, z: float = 5.0) -> list[Finding]:
    """Minutes whose 5xx count is far above the log's normal level (median + z * MAD)."""
    per_min: dict[datetime, list[Entry]] = defaultdict(list)
    all_minutes: set[datetime] = set()
    for e in entries:
        minute = e.ts.replace(second=0, microsecond=0)
        all_minutes.add(minute)
        if e.status >= 500:
            per_min[minute].append(e)
    if not all_minutes:
        return []
    counts = [len(per_min.get(m, [])) for m in sorted(all_minutes)]
    med = statistics.median(counts)
    mad = statistics.median(abs(c - med) for c in counts) or 1.0
    threshold = max(min_count, med + z * mad)
    hot = [m for m in sorted(per_min) if len(per_min[m]) >= threshold]
    # merge consecutive spike minutes into one finding: an outage is one incident
    runs: list[list[datetime]] = []
    for m in hot:
        if runs and m - runs[-1][-1] <= timedelta(minutes=1):
            runs[-1].append(m)
        else:
            runs.append([m])
    out = []
    for run in runs:
        es = [e for m in run for e in per_min[m]]
        ips = {e.ip for e in es}
        out.append(Finding(
            "error_spike", "site", run[0], run[-1] + timedelta(seconds=59), len(es),
            f"{len(es)} server errors in {len(run)} min (normal ~{med:g}/min, threshold {threshold:g}) "
            f"from {len(ips)} clients",
            es[:5],
        ))
    return out
