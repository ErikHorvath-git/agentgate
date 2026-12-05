"""The command line: policy test, policy check, audit verify."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentgate.audit import AuditLog
from agentgate.cli import main

from .helpers import FAKE_KEY, PEM, POLICY, SESSION, body, read_file, user

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def policy(tmp_path: Path) -> str:
    path = tmp_path / "policy.yaml"
    path.write_text(POLICY, encoding="utf-8")
    return str(path)


def write(tmp_path: Path, raw: bytes) -> str:
    path = tmp_path / "request.json"
    path.write_bytes(raw)
    return str(path)


def test_policy_test_shows_findings_decision_and_a_masked_diff(
    tmp_path: Path, policy: str, capsys: pytest.CaptureFixture[str]
) -> None:
    request = write(tmp_path, body(user("x"), *read_file("toolu_1", "/repo/s.py", f'KEY = "{FAKE_KEY}"')))
    assert main(["policy", "test", policy, request]) == 0
    out = capsys.readouterr().out
    assert "REDACT  aws-access-key" in out
    assert "at messages[2].content[0].content" in out
    assert '- KEY = "AKIA… (20 chars)"' in out
    assert "[REDACTED:aws-access-key:" in out
    assert "RELEASE (with redactions)" in out
    assert "the filtered request is clean" in out
    assert FAKE_KEY not in out  # tuning a policy does not print the secrets it finds


@pytest.mark.parametrize(
    ("content", "status", "label"),
    [("nothing here", 0, "RELEASE"), (f"session={SESSION}", 3, "HOLD FOR APPROVAL"), (PEM, 4, "BLOCK")],
)
def test_policy_test_exit_status_follows_the_decision(
    tmp_path: Path, policy: str, capsys: pytest.CaptureFixture[str], content: str, status: int, label: str
) -> None:
    request = write(tmp_path, body(user("x"), *read_file("toolu_1", "/repo/file.txt", content)))
    assert main(["policy", "test", policy, request]) == status
    assert label in capsys.readouterr().out


def test_policy_test_json_and_filtered_output(
    tmp_path: Path, policy: str, capsys: pytest.CaptureFixture[str]
) -> None:
    request = write(tmp_path, body(user(f"key {FAKE_KEY}")))
    filtered = tmp_path / "filtered.json"
    assert main(["policy", "test", policy, request, "--json", "--write-filtered", str(filtered)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["decision"] == "release" and report["modified"] is True and report["reinspect_ok"] is True
    assert report["findings"][0]["rule"] == "aws-access-key"
    assert FAKE_KEY not in filtered.read_text(encoding="utf-8")


def test_policy_test_on_the_demo_requests(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(ROOT)
    expected = {"log": 0, "redact": 0, "allowlisted": 0, "approve": 3, "block": 4}
    for name, status in expected.items():
        assert main(["policy", "test", "policies/default.yaml", f"demo/requests/{name}.json"]) == status, name
    out = capsys.readouterr().out
    assert "AGENTGATE_CANARY_service" not in out and "AKIAAGENTGATEFAKE001" not in out


def test_policy_check(tmp_path: Path, policy: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["policy", "check", policy]) == 0
    assert "aws-access-key" in capsys.readouterr().out
    broken = tmp_path / "broken.yaml"
    broken.write_text("mode: sometimes\n", encoding="utf-8")
    assert main(["policy", "check", str(broken)]) == 2
    assert "mode" in capsys.readouterr().err


def test_audit_verify(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for n in range(3):
        log.append("request", request_id=f"r{n}", decision="release")
    log.close()
    assert main(["audit", "verify", str(path)]) == 0
    assert "OK  3 entries, chain intact" in capsys.readouterr().out
    assert main(["audit", "verify", str(path), "--expect-head", log.head]) == 0
    capsys.readouterr()
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
    assert main(["audit", "verify", str(path)]) == 1
    assert "FAILED at line 2" in capsys.readouterr().out
    assert main(["audit", "verify", str(tmp_path / "missing.jsonl")]) == 2


def test_run_refuses_to_bind_to_a_public_address(policy: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["run", "--policy", policy, "--ui", "0.0.0.0:8788"]) == 2
    assert "loopback" in capsys.readouterr().err
