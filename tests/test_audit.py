"""The audit log: append-only JSONL with a hash chain, and verification that detects tampering."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from agentgate.audit import GENESIS, AuditError, AuditLog, body_key, decrypt_body, encrypt_body, verify


def write_log(path: Path, entries: int = 5) -> AuditLog:
    log = AuditLog(path)
    for n in range(entries):
        log.append("request", request_id=f"req{n}", decision="release", sha256_original="ab" * 32)
    log.close()
    return log


def lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def test_entries_are_chained(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = write_log(path)
    entries = [json.loads(line) for line in lines(path)]
    assert [e["seq"] for e in entries] == [1, 2, 3, 4, 5]
    assert entries[0]["prev_hash"] == GENESIS
    assert all(
        later["prev_hash"] == earlier["hash"] for earlier, later in zip(entries, entries[1:], strict=False)
    )
    report = verify(path)
    assert (report.ok, report.entries, report.head) == (True, 5, log.head)
    assert oct(path.stat().st_mode & 0o777) == "0o600"


def test_modified_entry_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    write_log(path)
    content = lines(path)
    content[2] = content[2].replace('"decision":"release"', '"decision":"block"')
    path.write_text("\n".join(content) + "\n", encoding="utf-8")
    report = verify(path)
    assert (report.ok, report.line, report.entries) == (False, 3, 2)
    assert "modified" in report.error


def test_removed_entry_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    write_log(path)
    content = lines(path)
    del content[1]
    path.write_text("\n".join(content) + "\n", encoding="utf-8")
    report = verify(path)
    assert (report.ok, report.line) == (False, 2)
    assert "removed" in report.error


def test_reordered_and_inserted_entries_are_detected(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    write_log(path)
    content = lines(path)
    swapped = [content[0], content[2], content[1], *content[3:]]
    path.write_text("\n".join(swapped) + "\n", encoding="utf-8")
    assert verify(path).ok is False
    # a forged entry with a recomputed hash of its own still breaks the next link
    forged = json.loads(content[1])
    forged["decision"] = "block"
    from agentgate.audit import entry_hash

    forged["hash"] = entry_hash(forged)
    path.write_text(
        "\n".join([content[0], json.dumps(forged, separators=(",", ":")), *content[2:]]) + "\n",
        encoding="utf-8",
    )
    report = verify(path)
    assert (report.ok, report.line) == (False, 3)


def test_cut_off_tail_needs_the_expected_head(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = write_log(path)
    content = lines(path)
    path.write_text("\n".join(content[:3]) + "\n", encoding="utf-8")
    assert verify(path).ok is True  # a shorter chain is still a valid chain…
    report = verify(path, expect_head=log.head)  # …unless the head was noted somewhere else
    assert report.ok is False
    assert "head" in report.error


def test_log_continues_an_existing_chain_and_refuses_a_broken_one(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    first = write_log(path, entries=2)
    second = AuditLog(path)
    assert (second.seq, second.head) == (2, first.head)
    second.append("request", request_id="later")
    second.close()
    assert verify(path).entries == 3
    content = lines(path)
    content[0] = content[0].replace("req0", "reqX")
    path.write_text("\n".join(content) + "\n", encoding="utf-8")
    with pytest.raises(AuditError, match="refusing to append"):
        AuditLog(path)


def test_garbage_lines_fail_verification(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    write_log(path, entries=1)
    with path.open("a", encoding="utf-8") as handle:
        handle.write("not json\n")
    report = verify(path)
    assert (report.ok, report.line, report.error) == (False, 2, "not JSON")


def test_bodies_are_stored_encrypted_and_bound_to_their_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AG_BODY_KEY", base64.urlsafe_b64encode(b"k" * 32).decode())
    key = body_key("AG_BODY_KEY")
    log = AuditLog(tmp_path / "audit.jsonl", key=key)
    secret_body = b'{"messages":[{"role":"user","content":"AKIAAGENTGATEFAKE001"}]}'
    log.store_body("req1", "original", secret_body)
    log.close()
    stored = tmp_path / "bodies" / "req1.original.enc"
    blob = stored.read_bytes()
    assert b"AKIAAGENTGATEFAKE001" not in blob
    assert oct(stored.stat().st_mode & 0o777) == "0o600"
    assert decrypt_body(key, "req1", "original", blob) == secret_body
    with pytest.raises(Exception):  # noqa: B017 - moved to another request id: authentication fails
        decrypt_body(key, "req2", "original", blob)
    with pytest.raises(Exception):  # noqa: B017 - one flipped bit
        decrypt_body(key, "req1", "original", blob[:-1] + bytes([blob[-1] ^ 1]))
    assert encrypt_body(key, "req1", "original", secret_body) != blob  # fresh nonce every time


def test_body_key_must_exist_and_be_32_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AG_BODY_KEY", raising=False)
    with pytest.raises(AuditError):
        body_key("AG_BODY_KEY")
    monkeypatch.setenv("AG_BODY_KEY", "too-short")
    with pytest.raises(AuditError):
        body_key("AG_BODY_KEY")


def test_without_a_key_no_body_is_written(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    log.store_body("req1", "original", b"secret")
    log.close()
    assert not (tmp_path / "bodies").exists()
