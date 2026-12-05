"""Tamper-evident audit log: append-only JSONL with a hash chain.

Every entry carries the hash of the previous one, so editing, removing or reordering an
entry breaks the chain from that line on. Cutting off the *end* of the file leaves a valid
shorter chain: that is only detectable against a head hash kept somewhere else
(`verify --expect-head`).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

GENESIS = "0" * 64


def canonical(entry: dict[str, Any]) -> bytes:
    return json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def entry_hash(entry: dict[str, Any]) -> str:
    return hashlib.sha256(canonical({k: v for k, v in entry.items() if k != "hash"})).hexdigest()


class AuditError(Exception):
    pass


def body_key(variable: str) -> bytes:
    """The AES-256 key for stored bodies: 32 bytes, base64 in the environment."""
    value = os.environ.get(variable, "")
    if not value:
        raise AuditError(f"store_bodies is on but ${variable} is not set (make one with: agentgate keygen)")
    try:
        key = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError as err:
        raise AuditError(f"${variable} is not base64") from err
    if len(key) != 32:
        raise AuditError(f"${variable} must decode to 32 bytes, got {len(key)}")
    return key


def encrypt_body(key: bytes, request_id: str, kind: str, body: bytes) -> bytes:
    nonce = os.urandom(12)
    return b"AGB1" + nonce + AESGCM(key).encrypt(nonce, body, f"{request_id}:{kind}".encode())


def decrypt_body(key: bytes, request_id: str, kind: str, blob: bytes) -> bytes:
    if blob[:4] != b"AGB1":
        raise AuditError("not an agentgate body file")
    return AESGCM(key).decrypt(blob[4:16], blob[16:], f"{request_id}:{kind}".encode())


class AuditLog:
    def __init__(self, path: str | Path, key: bytes | None = None) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._key = key
        self.seq = 0
        self.head = GENESIS
        if self.path.exists() and self.path.stat().st_size:
            report = verify(self.path)
            if not report.ok:
                raise AuditError(f"{self.path} does not verify ({report.error}); refusing to append to it")
            self.seq, self.head = report.entries, report.head
        self._file = self.path.open("a", encoding="utf-8")
        os.chmod(self.path, 0o600)

    def append(self, kind: str, **fields: Any) -> dict[str, Any]:
        with self._lock:
            entry: dict[str, Any] = {
                "seq": self.seq + 1,
                "ts": round(time.time(), 6),
                "kind": kind,
                **fields,
                "prev_hash": self.head,
            }
            entry["hash"] = entry_hash(entry)
            self._file.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")
            self._file.flush()
            os.fsync(self._file.fileno())
            self.seq, self.head = entry["seq"], entry["hash"]
            return entry

    def store_body(self, request_id: str, kind: str, body: bytes) -> None:
        if self._key is None:
            return
        directory = self.path.parent / "bodies"
        directory.mkdir(mode=0o700, exist_ok=True)
        target = directory / f"{request_id}.{kind}.enc"
        target.write_bytes(encrypt_body(self._key, request_id, kind, body))
        os.chmod(target, 0o600)

    def close(self) -> None:
        with self._lock:
            self._file.close()


@dataclass
class VerifyReport:
    ok: bool
    entries: int
    head: str
    error: str = ""
    line: int = 0


def verify(path: str | Path, expect_head: str | None = None) -> VerifyReport:
    """Recomputes the chain. Reports the first line that does not fit."""
    previous, count = GENESIS, 0
    with Path(path).open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                return VerifyReport(False, count, previous, "empty line", number)
            try:
                entry = json.loads(line)
            except ValueError:
                return VerifyReport(False, count, previous, "not JSON", number)
            if not isinstance(entry, dict) or "hash" not in entry:
                return VerifyReport(False, count, previous, "not an audit entry", number)
            if entry.get("seq") != count + 1:
                return VerifyReport(
                    False,
                    count,
                    previous,
                    f"sequence jumps to {entry.get('seq')} (expected {count + 1}): an entry was removed or reordered",
                    number,
                )
            if entry.get("prev_hash") != previous:
                return VerifyReport(
                    False,
                    count,
                    previous,
                    "prev_hash does not match the entry before: an entry was removed, inserted or reordered",
                    number,
                )
            if entry_hash(entry) != entry["hash"]:
                return VerifyReport(
                    False,
                    count,
                    previous,
                    "the entry was modified (its hash does not match its content)",
                    number,
                )
            previous, count = entry["hash"], count + 1
    if expect_head is not None and previous != expect_head:
        return VerifyReport(
            False,
            count,
            previous,
            "the chain is intact but does not end at the expected head: entries were cut off the end, or this is another log",
            count,
        )
    return VerifyReport(True, count, previous)
