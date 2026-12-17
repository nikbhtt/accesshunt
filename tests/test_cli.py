import csv
import gzip
import io
import json

from accesshunt.cli import main


def test_text_report_and_exit_code(example_log, capsys):
    allow = str(example_log.parent / "allowlist.txt")
    assert main([str(example_log), "--allowlist", allow]) == 1
    out = capsys.readouterr().out
    assert "9 incidents" in out and "3 critical" in out
    assert "CRITICAL sqli from 198.51.100.23" in out


def test_json_and_fail_on_never(example_log, tmp_path):
    out = tmp_path / "r.json"
    assert main([str(example_log), "--format", "json", "--out", str(out), "--fail-on", "never"]) == 0
    data = json.loads(out.read_text())
    assert data["summary"]["skipped"] == 1
    assert data["incidents"][0]["evidence"][0]["line"] > 0


def test_csv_min_severity_and_gzip(example_log, tmp_path, capsys):
    gz = tmp_path / "access.log.gz"
    gz.write_bytes(gzip.compress(example_log.read_bytes()))
    main([str(gz), "--format", "csv", "--min-severity", "critical"])
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert rows and {r["severity"] for r in rows} == {"critical"}


def test_clean_log_exits_zero(tmp_path, mkline):
    p = tmp_path / "ok.log"
    p.write_text("\n".join(mkline(at=i) for i in range(10)) + "\n")
    assert main([str(p)]) == 0


def test_unreadable_or_wrong_format_exits_two(tmp_path, capsys):
    p = tmp_path / "x.log"
    p.write_text("this is not\nan access log\n")
    assert main([str(p)]) == 2
    assert main([str(tmp_path / "missing.log")]) == 2
