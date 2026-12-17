"""Render incidents as text, JSON or CSV."""
from __future__ import annotations

import csv
import io
import json
from collections import Counter

from .incidents import SEVERITIES, Incident
from .parser import ParseStats


def summary(incidents: list[Incident], stats: ParseStats) -> dict:
    return {
        "lines": stats.lines,
        "parsed": stats.parsed,
        "skipped": stats.skipped,
        "incidents": len(incidents),
        "by_severity": {s: n for s, n in Counter(i.severity for i in incidents).items()},
        "by_category": dict(Counter(i.category for i in incidents).most_common()),
    }


def to_json(incidents: list[Incident], stats: ParseStats) -> str:
    return json.dumps({"summary": summary(incidents, stats),
                       "incidents": [i.to_dict() for i in incidents]}, indent=2)


def to_csv(incidents: list[Incident]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["severity", "category", "source", "first_seen", "last_seen", "requests",
                "successful", "signatures", "detail", "evidence_lines"])
    for i in incidents:
        w.writerow([i.severity, i.category, i.key, i.first.isoformat(), i.last.isoformat(),
                    i.requests, i.successful, " ".join(i.signatures), i.detail,
                    " ".join(str(e.line_no) for e in i.evidence)])
    return buf.getvalue()


def to_text(incidents: list[Incident], stats: ParseStats, max_evidence: int = 3) -> str:
    s = summary(incidents, stats)
    lines = [f"accesshunt: {s['parsed']} requests parsed ({s['skipped']} unparseable lines), "
             f"{s['incidents']} incidents"]
    if s["by_severity"]:
        lines.append("  " + ", ".join(f"{s['by_severity'][k]} {k}" for k in reversed(SEVERITIES)
                                      if k in s["by_severity"]))
    for n, i in enumerate(incidents, 1):
        ok = f", {i.successful} answered 2xx" if i.successful else ""
        sig = f" [{' '.join(i.signatures)}]" if i.signatures else ""
        lines.append("")
        lines.append(f"#{n} {i.severity.upper()} {i.category} from {i.key}{sig}")
        lines.append(f"   {i.first:%Y-%m-%d %H:%M:%S} .. {i.last:%H:%M:%S}, {i.requests} requests{ok}")
        lines.append(f"   {i.detail}")
        for e in i.evidence[:max_evidence]:
            text = e.raw if len(e.raw) <= 160 else e.raw[:157] + "..."
            lines.append(f"   L{e.line_no}: {text}")
    return "\n".join(lines) + "\n"
