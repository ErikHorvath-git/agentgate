"""Deterministic placeholders and masking.

The same value always becomes the same placeholder for the lifetime of the HMAC key, so the
conversation prefix the agent re-sends on every turn is byte-stable after redaction and the
provider's prompt cache keeps hitting. See DESIGN.md, section 4.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets

PLACEHOLDER = re.compile(r"\[REDACTED:[\w.-]+:[0-9a-f]{8}\]")


class Redactor:
    def __init__(self, key: bytes, ephemeral: bool = False) -> None:
        if len(key) < 16:
            raise ValueError("the HMAC key must be at least 16 bytes")
        self._key = key
        #: True when the key was generated for this run (placeholders change after a restart)
        self.ephemeral = ephemeral

    @classmethod
    def from_env(cls, variable: str) -> Redactor:
        value = os.environ.get(variable, "")
        if value:
            return cls(hashlib.sha256(value.encode()).digest())
        return cls(secrets.token_bytes(32), ephemeral=True)

    def _digest(self, purpose: str, label: str, value: str) -> str:
        message = b"\x00".join((purpose.encode(), label.encode(), value.encode("utf-8", "surrogatepass")))
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    def placeholder(self, label: str, value: str) -> str:
        return f"[REDACTED:{label}:{self._digest('placeholder', label, value)[:8]}]"

    def fingerprint(self, rule: str, value: str) -> str:
        """Identifies a finding for the approval memory without keeping its value."""
        return self._digest("approval", rule, value)[:32]


def mask(value: str) -> str:
    """What the UI and the audit log show instead of a match: at most its first four
    characters (fewer for short values, so a short secret is not shown almost whole)."""
    shown = min(4, len(value) // 3)
    head = re.sub(r"\s", " ", value[:shown])
    return f"{head}… ({len(value)} chars)"


def placeholder_spans(text: str) -> list[tuple[int, int]]:
    if "[REDACTED:" not in text:
        return []
    return [match.span() for match in PLACEHOLDER.finditer(text)]
