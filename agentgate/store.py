"""Request records for the operator UI, and approvals.

Records hold only what may be displayed: facts, masked findings, masked diff hunks. Bodies
are not kept here.
"""

from __future__ import annotations

import asyncio
import os
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

HELD = "HELD"
INSPECTED = "INSPECTED"
REDACTED = "REDACTED"
AWAITING = "AWAITING_APPROVAL"
RELEASED = "RELEASED"
BLOCKED = "BLOCKED"
DRY_RUN = "DRY_RUN"
PASSED = "PASSED"  # monitor mode, and paths that are not Messages API calls
FINAL = (RELEASED, BLOCKED, DRY_RUN, PASSED)

_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def new_id() -> str:
    """Sortable by time, unique: 48 bits of milliseconds and 40 random bits (Crockford base32)."""
    number = (int(time.time() * 1000) << 40) | int.from_bytes(os.urandom(5), "big")
    chars = []
    for _ in range(18):
        chars.append(_ALPHABET[number & 31])
        number >>= 5
    return "".join(reversed(chars))


@dataclass
class Record:
    id: str
    method: str
    path: str
    mode: str
    created: float = field(default_factory=time.time)
    state: str = HELD
    states: list[str] = field(default_factory=lambda: [HELD])
    timeline: list[dict[str, Any]] = field(default_factory=list)
    info: dict[str, Any] = field(default_factory=dict)
    auth: str = "none"  # the kind of credential the client sent, never the credential
    decision: str = ""
    would: str = ""  # monitor / dry-run: what enforce would have done
    reasons: list[str] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    allowed: list[dict[str, Any]] = field(default_factory=list)
    reinspect: dict[str, Any] = field(default_factory=dict)
    hunks: list[dict[str, Any]] = field(default_factory=list)
    hashes: dict[str, Any] = field(default_factory=dict)
    approval: dict[str, Any] = field(default_factory=dict)
    response: dict[str, Any] = field(default_factory=dict)
    policy_hash: str = ""
    updated: float = field(default_factory=time.time)
    _mark: float = field(default_factory=time.perf_counter, repr=False)

    def stage(self, name: str, detail: str = "", duration_ms: float | None = None) -> None:
        """Adds a timeline entry; the duration is the time since the previous entry unless given."""
        now = time.perf_counter()
        elapsed = (now - self._mark) * 1000 if duration_ms is None else duration_ms
        self._mark = now
        self.timeline.append({"stage": name, "at": time.time(), "ms": round(elapsed, 2), "detail": detail})
        self.updated = time.time()

    def move(self, state: str) -> None:
        self.state = state
        self.states.append(state)
        self.updated = time.time()

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding["action"]] = counts.get(finding["action"], 0) + 1
        return {
            "id": self.id,
            "created": self.created,
            "updated": self.updated,
            "state": self.state,
            "states": self.states,
            "method": self.method,
            "path": self.path,
            "mode": self.mode,
            "decision": self.decision,
            "would": self.would,
            "info": self.info,
            "counts": counts,
            "response_findings": len(self.response.get("findings", [])),
            "waiting": self.state == AWAITING,
            "deadline": self.approval.get("deadline"),
        }

    def detail(self) -> dict[str, Any]:
        out = self.summary()
        out.update(
            timeline=self.timeline,
            reasons=self.reasons,
            findings=self.findings,
            allowed=self.allowed,
            reinspect=self.reinspect,
            hunks=self.hunks,
            hashes=self.hashes,
            approval=self.approval,
            response=self.response,
            policy_hash=self.policy_hash,
            auth=self.auth,
        )
        return out


class Store:
    """The last `limit` records, pending approvals and the approval memory of this run."""

    def __init__(self, limit: int = 500) -> None:
        self.records: OrderedDict[str, Record] = OrderedDict()
        self.limit = limit
        self._waiting: dict[str, asyncio.Future[tuple[str, str]]] = {}
        self._memory: dict[str, str] = {}
        self.status: dict[str, Any] = {}

    def add(self, record: Record) -> None:
        self.records[record.id] = record
        while len(self.records) > self.limit:
            oldest = next(iter(self.records))
            if oldest in self._waiting:
                break
            del self.records[oldest]

    def get(self, record_id: str) -> Record | None:
        return self.records.get(record_id)

    def listing(self) -> list[dict[str, Any]]:
        return [record.summary() for record in reversed(self.records.values())]

    # ---- approval memory (engine.Memory)
    def recall(self, fingerprint: str) -> str | None:
        return self._memory.get(fingerprint)

    def remember(self, fingerprints: list[str], outcome: str) -> None:
        for fingerprint in fingerprints:
            if fingerprint:
                self._memory[fingerprint] = outcome

    # ---- approvals
    async def wait(self, record_id: str, timeout: float) -> tuple[str, str]:
        """Waits for the operator. → (outcome, by): outcome is approved | denied | timeout."""
        future: asyncio.Future[tuple[str, str]] = asyncio.get_running_loop().create_future()
        self._waiting[record_id] = future
        try:
            return await asyncio.wait_for(future, timeout)
        except TimeoutError:
            return "timeout", "timeout"
        finally:
            self._waiting.pop(record_id, None)

    def resolve(self, record_id: str, outcome: str, by: str = "operator") -> bool:
        """Called by the UI (same event loop). False when the request is not waiting any more."""
        future = self._waiting.get(record_id)
        if future is None or future.done():
            return False
        future.set_result((outcome, by))
        return True
