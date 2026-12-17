import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

T0 = datetime(2026, 12, 10, 9, 0, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))


def line(ip="10.0.0.1", target="/", status=200, method="GET", ua="Mozilla/5.0", at=0, size=100):
    ts = T0 + timedelta(seconds=at)
    return f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S %z}] "{method} {target} HTTP/1.1" {status} {size} "-" "{ua}"'


@pytest.fixture
def mkline():
    return line


@pytest.fixture(scope="session")
def example_log():
    """The synthetic sample log. It is generated (deterministically) rather than committed."""
    examples = Path(__file__).resolve().parents[1] / "examples"
    log = examples / "access.log"
    if not log.exists() or not (examples / "allowlist.txt").exists():
        subprocess.run([sys.executable, str(examples / "build_example.py")], check=True,
                       capture_output=True)
    return log
