"""Parse nginx/Apache access logs (common and combined formats)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator
from urllib.parse import unquote_plus

# host ident user [time] "request" status size ["referer" "ua"] [extra...]
_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?'
)
_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"


@dataclass(frozen=True)
class Entry:
    line_no: int
    ip: str
    ts: datetime
    method: str
    target: str          # raw path + query as logged
    decoded: str         # target after up to two rounds of URL decoding, lower-cased
    path: str            # decoded path without query string
    status: int
    size: int
    referer: str
    ua: str
    raw: str


def decode(target: str, rounds: int = 2) -> str:
    """URL-decode repeatedly so double-encoded payloads (%252e) are visible."""
    out = target
    for _ in range(rounds):
        nxt = unquote_plus(out)
        if nxt == out:
            break
        out = nxt
    return out.lower()


def parse_line(line: str, line_no: int = 0) -> Entry | None:
    m = _LINE.match(line.rstrip("\r\n"))
    if not m:
        return None
    try:
        ts = datetime.strptime(m["time"], _TIME_FMT)
    except ValueError:
        return None
    parts = m["request"].split(" ")
    if len(parts) >= 2:
        method, target = parts[0].upper(), parts[1]
    else:  # garbage request line, e.g. a TLS handshake sent to port 80
        method, target = "-", m["request"]
    decoded = decode(target)
    return Entry(
        line_no=line_no,
        ip=m["ip"],
        ts=ts,
        method=method,
        target=target,
        decoded=decoded,
        path=decoded.split("?", 1)[0],
        status=int(m["status"]),
        size=0 if m["size"] == "-" else int(m["size"]),
        referer=m["referer"] or "",
        ua=m["ua"] or "",
        raw=line.rstrip("\r\n"),
    )


@dataclass
class ParseStats:
    lines: int = 0
    parsed: int = 0

    @property
    def skipped(self) -> int:
        return self.lines - self.parsed


def parse_lines(lines: Iterable[str], stats: ParseStats | None = None) -> Iterator[Entry]:
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        if stats is not None:
            stats.lines += 1
        e = parse_line(line, n)
        if e is not None:
            if stats is not None:
                stats.parsed += 1
            yield e
