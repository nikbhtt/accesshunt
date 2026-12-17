"""Per-request signatures: what a single request line tells you.

Each signature looks at the decoded target (path + query) or the user agent.
Patterns are deliberately conservative: a hit should be worth a human look.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .parser import Entry


@dataclass(frozen=True)
class Signature:
    id: str
    category: str
    field: str            # "target" or "ua"
    pattern: re.Pattern
    description: str


def _sig(id_, category, field, pattern, description):
    return Signature(id_, category, field, re.compile(pattern, re.I), description)


SIGNATURES: list[Signature] = [
    # path traversal / local file inclusion
    _sig("PT001", "path_traversal", "target", r"(?:\.\.[/\\]){2,}|\.\.[/\\].*(?:etc|windows|boot)",
         "directory traversal sequence"),
    _sig("PT002", "path_traversal", "target", r"/etc/(?:passwd|shadow|hosts)\b|win\.ini|boot\.ini",
         "request for a well-known OS file"),
    _sig("PT003", "path_traversal", "target", r"(?:php|file|zip|expect)://", "stream wrapper in parameter"),
    # SQL injection probes
    _sig("SQ001", "sqli", "target", r"\bunion\b[\s/*]+(?:all[\s/*]+)?select\b", "UNION SELECT"),
    _sig("SQ002", "sqli", "target", r"'\s*(?:or|and)\s*'?\d+'?\s*=\s*'?\d+|'\s*or\s*'[^']*'\s*=\s*'",
         "tautology (' or 1=1)"),
    _sig("SQ003", "sqli", "target", r"\b(?:sleep|pg_sleep)\s*\(\s*\d|\bbenchmark\s*\(\s*\d|waitfor\s+delay\s+'",
         "time-based blind SQLi"),
    _sig("SQ004", "sqli", "target", r"information_schema|sysobjects|@@version|\bxp_cmdshell\b",
         "database metadata probe"),
    # cross-site scripting probes
    _sig("XS001", "xss", "target", r"<\s*script|javascript:|on(?:error|load|mouseover)\s*=|<\s*svg[^>]*on\w+",
         "script injection"),
    # command injection / template injection / log4shell
    _sig("CI001", "command_injection", "target",
         r"(?:;|\||`|\$\()\s*(?:id|whoami|uname|cat\s+/etc|wget\s|curl\s|nc\s|bash\b|sh\s+-c)",
         "shell command in parameter"),
    _sig("CI002", "command_injection", "target", r"\$\{jndi:", "JNDI lookup (Log4Shell)"),
    _sig("CI003", "command_injection", "ua", r"\$\{jndi:|\(\)\s*\{\s*:;\s*\}", "JNDI or Shellshock in user agent"),
    # sensitive file and admin panel probes
    _sig("SF001", "sensitive_file", "target",
         r"/\.(?:env|git/(?:config|head)|svn/entries|htpasswd|aws/credentials|ds_store)\b",
         "dotfile or VCS metadata"),
    _sig("SF002", "sensitive_file", "target",
         r"\.(?:bak|old|orig|swp|sql|tar\.gz|zip)(?:$|\?)|wp-config\.php\.|/backup(?:s)?/",
         "backup or dump file"),
    _sig("SF003", "admin_probe", "target",
         r"^/(?:phpmyadmin|pma|wp-admin|wp-login\.php|administrator|manager/html|server-status|actuator|solr|console)\b",
         "admin panel or management endpoint"),
    # tooling
    _sig("UA001", "scanner_ua", "ua",
         r"sqlmap|nikto|nuclei|masscan|zgrab|gobuster|dirbuster|wpscan|nmap scripting|acunetix|netsparker|feroxbuster|ffuf|wfuzz",
         "known scanning tool user agent"),
]

CATEGORY_WEIGHT = {
    "command_injection": 9,
    "sqli": 8,
    "path_traversal": 8,
    "xss": 6,
    "sensitive_file": 5,
    "admin_probe": 3,
    "scanner_ua": 4,
}


@dataclass(frozen=True)
class Hit:
    entry: Entry
    signature: Signature


def match(entry: Entry, signatures: list[Signature] = SIGNATURES) -> list[Hit]:
    hits = []
    for sig in signatures:
        text = entry.decoded if sig.field == "target" else entry.ua
        if text and sig.pattern.search(text):
            hits.append(Hit(entry, sig))
    return hits
