"""What a detector is: something that maps a segment to spans."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from ..messages import Segment


@dataclass(frozen=True)
class Span:
    """A match inside segment.text. For kind == "meta" segments the span covers the whole text."""

    start: int
    end: int
    note: str = ""


class Detector(Protocol):
    #: segment kinds this detector looks at ("text", "thinking", "meta")
    kinds: tuple[str, ...]

    def find(self, segment: Segment) -> list[Span]: ...


class DetectorError(Exception):
    """A detector could not be built from its policy options."""
