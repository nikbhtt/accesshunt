# accesshunt

Find attack traffic in your own nginx or Apache access logs and get a short list of incidents. Each incident comes with the log lines that prove it.

**The problem.** A small team running a web shop or an API usually has access logs but nobody reading them. Grepping for `union select` finds some attacks, but it misses double-encoded payloads, says nothing about whether an attack worked, and buries real issues under thousands of single-line hits. Behavioural attacks never show up in a grep at all: content-discovery scanners, credential stuffing spread across many IPs, a sudden wall of 502s after a deploy.

**What accesshunt does**
- Parses common and combined log formats, including `.gz` files and stdin. Lines it can't parse are counted and skipped, not fatal.
- URL-decodes each request twice, so `%252e%252e%252f` shows up as `../`.
- Matches 15 conservative signatures:
  - path traversal and LFI;
  - SQL injection (UNION, tautologies, time-based, metadata probes);
  - XSS;
  - command injection and Log4Shell, in the URL or the user agent;
  - dotfile, backup and admin-panel probes;
  - known scanner user agents.
- Runs three behavioural detectors:
  - **scanner**: one IP requesting many distinct paths and mostly getting 4xx back;
  - **credential stuffing**: login POST bursts from one IP, or a *distributed* burst of many IPs with only a few attempts each. Accepted logins inside a burst are counted;
  - **error spike**: minutes whose 5xx count is far above the log's own median, using median + 5×MAD. Consecutive minutes are merged into one incident.
- Groups hits by category and source into **incidents** and ranks them by severity:
  - an attack the server answered with 2xx is escalated. A UNION SELECT that returned 200 and 48 KB is `critical`; the same probe answered 403 is `high`;
  - successful requests go first in the evidence.
- Writes the report as text, JSON or CSV. `--fail-on` sets a CI or cron exit code.

## Quick start

```bash
pip install -e .[dev]
python examples/build_example.py          # writes the synthetic sample log (not committed)
accesshunt examples/access.log --allowlist examples/allowlist.txt
```

Output on the sample log (1,192 synthetic requests; all IPs are documentation or private ranges):

```
accesshunt: 1192 requests parsed (1 unparseable lines), 9 incidents
  3 critical, 3 high, 2 medium, 1 low

#1 CRITICAL credential_stuffing from 198.51.100.99
   2026-12-10 10:20:03 .. 10:23:00, 60 requests, 2 answered 2xx
   60 login POSTs (58 rejected, 2 accepted), peak 60 in 5 min
   L733: 198.51.100.99 - - [10/Dec/2026:10:20:54 +0530] "POST /login HTTP/1.1" 302 120 ...

#2 CRITICAL sqli from 198.51.100.23 [SQ001 SQ002 SQ003 SQ004]
   2026-12-10 09:45:08 .. 09:45:20, 4 requests, 1 answered 2xx
   L432: ... "GET /products?id=-1%20UNION%20ALL%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 200 48211 ...
...
```

The sample also contains:
- a 44-path content scanner that found `/.git/config`;
- double-encoded traversal attempts that were blocked;
- a Log4Shell probe in the user agent;
- 75 failed logins spread over 25 IPs;
- a one-minute 502 spike.

Without the allowlist you get a tenth incident: your own uptime checker polling `/server-status`.

## Options

| Flag | Meaning |
| --- | --- |
| `--format text\|json\|csv` | report format (default text) |
| `--out FILE` | write the report to a file |
| `--allowlist FILE` | IPs or CIDRs to ignore, one per line, `#` comments allowed |
| `--min-severity LEVEL` | hide incidents below `low`/`medium`/`high`/`critical` |
| `--fail-on LEVEL\|never` | exit 1 if any incident is at or above LEVEL (default `high`) |
| `--scan-min-requests N` | requests in 10 min before an IP can count as a scanner (default 30) |
| `--login-per-ip N` | login POSTs in 5 min before one IP counts as stuffing (default 20) |

Exit codes: `0` nothing at or above `--fail-on`, `1` at least one incident, `2` unreadable input or no line in a known format.

## Design choices

- **Incidents, not hits.** One sqlmap run produces dozens of matching lines. Grouping by category and source turns that into a single item with first and last seen times, a request count and five evidence lines, which is what a reviewer actually triages.
- **The response status matters.** Most log alerting ignores it. A blocked probe is background noise for a public site, while a probe that got a 200 deserves attention today, so severity takes the 2xx count into account.
- **A conservative signature set.** Each pattern was checked against benign look-alikes like `?q=union+station` and `?q=sleep+mask`, and the tests keep those cases. Time-based SQLi needs `sleep(` followed by a number, not just the word.
- **Baselines from the log itself.** The error-spike threshold is the median plus 5×MAD of the per-minute 5xx count, with a floor of 10. A noisy API and a quiet brochure site both get sensible thresholds without tuning.
- **Distributed stuffing is a separate shape.** Per-IP rate limits miss 25 IPs making 3 attempts each. Failed logins are also counted across all IPs in a sliding window.
- **No dependencies.** The tool uses only the standard library, so it runs on the box that has the logs.

## Scope

This is a defensive tool for logs you own. It reads files and never sends traffic anywhere. It complements a WAF or SIEM rather than replacing them: the signatures are tuned to be easy to review, not exhaustive.

## Tests

```bash
pytest -q
```

22 tests cover:
- parser edge cases (escaped quotes, common format, TLS garbage on port 80, double encoding);
- each signature family, with benign look-alikes that must not match;
- the three behavioural detectors, with positive and negative cases;
- severity escalation, CIDR allowlists, and an end-to-end run on the sample log;
- the CLI's formats, gzip input and exit codes.

CI runs them on Python 3.10 and 3.12, then checks the sample report.

## License

MIT
