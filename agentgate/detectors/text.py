"""Detectors that read text: regex, keyword lists, high-entropy tokens."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

from ..messages import Segment
from .base import DetectorError, Span


class RegexDetector:
    kinds: tuple[str, ...] = ("text", "thinking", "meta")

    def __init__(
        self, pattern: str, ignore_case: bool = False, multiline: bool = False, group: int | str = 0
    ) -> None:
        flags = (re.IGNORECASE if ignore_case else 0) | (re.MULTILINE if multiline else 0)
        try:
            self.pattern = re.compile(pattern, flags)
        except re.error as err:
            raise DetectorError(f"invalid regular expression {pattern!r}: {err}") from err
        if (
            isinstance(group, int)
            and group > self.pattern.groups
            or isinstance(group, str)
            and group not in self.pattern.groupindex
        ):
            raise DetectorError(f"pattern {pattern!r} has no group {group!r}")
        self.group = group

    def find(self, segment: Segment) -> list[Span]:
        spans = []
        for match in self.pattern.finditer(segment.text):
            start, end = match.span(self.group)
            if end > start:
                spans.append(Span(start, end))
        return spans


def load_keywords(path: Path) -> list[str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as err:
        raise DetectorError(f"keyword file {path}: {err.strerror or err}") from err
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]


class KeywordsDetector:
    kinds: tuple[str, ...] = ("text", "thinking", "meta")

    def __init__(self, words: list[str], case_insensitive: bool = False, whole_word: bool = False) -> None:
        words = sorted({word for word in words if word}, key=len, reverse=True)
        if not words:
            raise DetectorError("keyword detector without keywords")
        body = "|".join(re.escape(word) for word in words)
        if whole_word:
            body = rf"(?<!\w)(?:{body})(?!\w)"
        self.pattern = re.compile(body, re.IGNORECASE if case_insensitive else 0)
        self.count = len(words)

    def find(self, segment: Segment) -> list[Span]:
        return [Span(match.start(), match.end()) for match in self.pattern.finditer(segment.text)]


def shannon_entropy(text: str) -> float:
    """Bits per character."""
    if not text:
        return 0.0
    total = len(text)
    return -sum(count / total * math.log2(count / total) for count in Counter(text).values())


# (character class, what may follow the token). `=` is base64 padding only: as part of the
# class, `name=value` would be one token.
_CHARSETS = {
    "base64": (r"[A-Za-z0-9+/_-]", r"={0,2}"),
    "hex": (r"[0-9a-fA-F]", ""),
    "alnum": (r"[A-Za-z0-9]", ""),
}


class EntropyDetector:
    """Long tokens that look random. Paths, words and identifiers are the false positives,
    so a candidate must mix character classes and must not be mostly path separators."""

    kinds: tuple[str, ...] = ("text", "thinking")

    def __init__(
        self,
        min_length: int = 24,
        min_entropy: float = 4.2,
        charset: str = "base64",
        require_mixed: bool = True,
    ) -> None:
        if charset not in _CHARSETS:
            raise DetectorError(f"unknown charset {charset!r} (known: {', '.join(_CHARSETS)})")
        char_class, tail = _CHARSETS[charset]
        self.token = re.compile(f"{char_class}{{{min_length},}}{tail}")
        self.min_entropy = min_entropy
        self.charset = charset
        self.require_mixed = require_mixed

    def candidate(self, token: str) -> bool:
        if self.require_mixed:
            has_digit = any(char.isdigit() for char in token)
            has_letter = any(char.isalpha() for char in token)
            if not (has_digit and has_letter):
                return False
            if self.charset != "hex" and not (
                any(char.islower() for char in token) and any(char.isupper() for char in token)
            ):
                return False
        if self.charset == "base64" and token.count("/") / len(token) > 0.08:
            return False  # a file path, not a token
        return shannon_entropy(token) >= self.min_entropy

    def find(self, segment: Segment) -> list[Span]:
        spans = []
        for match in self.token.finditer(segment.text):
            if self.candidate(match.group(0).rstrip("=")):
                spans.append(
                    Span(
                        match.start(),
                        match.end(),
                        f"entropy {shannon_entropy(match.group(0).rstrip('=')):.2f}",
                    )
                )
        return spans
