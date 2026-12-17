from accesshunt.parser import ParseStats, decode, parse_line, parse_lines


def test_parses_combined_format(mkline):
    e = parse_line(mkline(ip="192.0.2.1", target="/search?q=red+kurta", status=404, ua="curl/8"), 7)
    assert (e.ip, e.method, e.status, e.ua, e.line_no) == ("192.0.2.1", "GET", 404, "curl/8", 7)
    assert e.path == "/search" and e.decoded == "/search?q=red kurta"
    assert e.ts.utcoffset().total_seconds() == 5.5 * 3600


def test_parses_common_format_without_referer_and_ua():
    e = parse_line('10.0.0.9 - alice [10/Dec/2026:09:00:00 +0000] "GET /a HTTP/1.0" 200 -')
    assert e.ua == "" and e.size == 0 and e.path == "/a"


def test_double_encoding_is_decoded():
    assert decode("/f?x=%252e%252e%252fetc%252fpasswd") == "/f?x=../etc/passwd"


def test_escaped_quotes_inside_request_and_ua():
    raw = '10.0.0.1 - - [10/Dec/2026:09:00:00 +0000] "GET /q?a=\\"x\\" HTTP/1.1" 200 5 "-" "ua \\"quoted\\""'
    e = parse_line(raw)
    assert e is not None and e.status == 200


def test_garbage_lines_are_counted_not_fatal(mkline):
    stats = ParseStats()
    entries = list(parse_lines([mkline(), "\x16\x03\x01 garbage", "", mkline(at=5)], stats))
    assert len(entries) == 2 and stats.lines == 3 and stats.skipped == 1


def test_non_http_request_line_kept_with_dash_method():
    e = parse_line('10.0.0.1 - - [10/Dec/2026:09:00:00 +0000] "\\x16\\x03\\x01" 400 0 "-" "-"')
    assert e.method == "-" and e.status == 400
