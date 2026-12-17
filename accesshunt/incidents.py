"""Group signature hits and behavioural findings into incidents a human can triage."""
from __future__ import annotations

import ipaddress
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from .behaviour import Finding, credential_stuffing, error_spikes, scanners
from .parser import Entry
from .signatures import CATEGORY_WEIGHT, SIGNATURES, Hit, Signature, match

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass
class Incident:
    category: str
    key: str
    severity: str
    first: datetime
    last: datetime
    requests: int
    detail: str
    signatures: list[str] = field(default_factory=list)
    successful: int = 0           # attack requests the server answered with 2xx
    evidence: list[Entry] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "source": self.key,
            "severity": self.severity,
            "first_seen": self.first.isoformat(),
            "last_seen": self.last.isoformat(),
            "requests": self.requests,
            "successful": self.successful,
            "signatures": self.signatures,
            "detail": self.detail,
            "evidence": [{"line": e.line_no, "text": e.raw} for e in self.evidence],
        }


class Allowlist:
    """IPs/CIDRs to ignore, e.g. your own uptime checker or authorised scanner."""

    def __init__(self, items: list[str] | None = None):
        self.nets = [ipaddress.ip_network(i.strip(), strict=False)
                     for i in (items or []) if i.strip() and not i.strip().startswith("#")]

    def __contains__(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in self.nets)


def _severity(category: str, n: int, successful: int) -> str:
    weight = CATEGORY_WEIGHT.get(category, 3)
    if successful and weight >= 8:
        return "critical"     # e.g. traversal or SQLi that got a 200 back: check it now
    if successful and weight >= 5 or weight >= 8:
        return "high"
    if weight >= 5 or n >= 20:
        return "medium"
    return "low"


def _from_hits(hits: list[Hit]) -> list[Incident]:
    groups: dict[tuple[str, str], list[Hit]] = defaultdict(list)
    for h in hits:
        groups[(h.signature.category, h.entry.ip)].append(h)
    out = []
    for (cat, ip), hs in groups.items():
        entries = sorted({h.entry.line_no: h.entry for h in hs}.values(), key=lambda e: e.ts)
        sigs = sorted({h.signature.id for h in hs})
        ok = [e for e in entries if 200 <= e.status < 300]
        descs = sorted({h.signature.description for h in hs})
        # successful attempts first in the evidence: they are what a reviewer needs
        evidence = (ok + [e for e in entries if e not in ok])[:5]
        out.append(Incident(
            cat, ip, _severity(cat, len(entries), len(ok)), entries[0].ts, entries[-1].ts,
            len(entries), "; ".join(descs), sigs, len(ok), evidence,
        ))
    return out


def _from_finding(f: Finding) -> Incident:
    sev = {"scanner": "medium", "credential_stuffing": "high", "error_spike": "medium"}[f.category]
    successful = f.successful
    if f.category == "credential_stuffing":
        # accepted logins inside a stuffing burst are likely account takeovers
        sev = "critical" if successful else "high"
    return Incident(f.category, f.key, sev, f.first, f.last, f.count, f.detail,
                    [], successful, f.evidence)


def hunt(entries: list[Entry], allowlist: Allowlist | None = None,
         signatures: list[Signature] = SIGNATURES, **thresholds) -> list[Incident]:
    allow = allowlist or Allowlist()
    kept = [e for e in entries if e.ip not in allow]
    hits = [h for e in kept for h in match(e, signatures)]
    incidents = _from_hits(hits)
    incidents += [_from_finding(f) for f in scanners(kept, **thresholds.get("scanner", {}))]
    incidents += [_from_finding(f) for f in credential_stuffing(kept, **thresholds.get("stuffing", {}))]
    incidents += [_from_finding(f) for f in error_spikes(kept, **thresholds.get("spike", {}))]
    incidents.sort(key=lambda i: (-SEVERITIES.index(i.severity), -i.requests, i.first))
    return incidents
