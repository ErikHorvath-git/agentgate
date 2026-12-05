"""Detectors that look at where content comes from or how big it is, and user plugins."""

from __future__ import annotations

import importlib
import sys
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from ..globs import glob_match
from ..messages import Segment
from .base import DetectorError, Span


class PathDetector:
    """Matches tool calls that name a file matching one of the globs.

    In the tool call itself the span is the path; in the correlated tool result the span is
    the whole content, because all of it came from that file.
    """

    kinds: tuple[str, ...] = ("text",)

    def __init__(self, globs: list[str]) -> None:
        if not globs:
            raise DetectorError("path detector without globs")
        self.globs = tuple(globs)

    def find(self, segment: Segment) -> list[Span]:
        matched = [path for path in segment.files if any(glob_match(glob, path) for glob in self.globs)]
        if not matched:
            return []
        if segment.scope == "tool_result":
            return [Span(0, len(segment.text), f"content of {matched[0]}")] if segment.text else []
        if segment.scope != "tool_use_input":
            return []
        spans = []
        for path in matched:
            start = segment.text.find(path)
            while start >= 0:
                spans.append(Span(start, start + len(path), "path named by the tool call"))
                start = segment.text.find(path, start + len(path))
        return spans


class SizeDetector:
    """Size limits: the whole request, and single images or documents."""

    kinds: tuple[str, ...] = ("meta",)

    def __init__(self, max_request_kb: float | None = None, max_attachment_kb: float | None = None) -> None:
        if max_request_kb is None and max_attachment_kb is None:
            raise DetectorError("size detector needs max_request_kb or max_attachment_kb")
        self.max_request_kb = max_request_kb
        self.max_attachment_kb = max_attachment_kb

    def find(self, segment: Segment) -> list[Span]:
        size_kb = float(segment.meta.get("bytes", 0)) / 1024
        limit = self.max_request_kb if segment.scope == "request" else self.max_attachment_kb
        if limit is None or segment.scope not in ("request", "image", "document") or size_kb <= limit:
            return []
        return [Span(0, len(segment.text), f"{size_kb:.0f} kB > {limit:g} kB")]


class PluginDetector:
    """A function from a module of yours: detect(text, context) -> spans.

    A span is (start, end), (start, end, note) or {"start": …, "end": …, "note": …}.
    context: {"scope", "path", "files", "tool", "kind"}. The module is imported from the
    working directory or the policy's directory. It runs inside the gateway with all of its
    rights: a policy file is trusted code.
    """

    kinds: tuple[str, ...] = ("text", "thinking")

    def __init__(self, module: str, function: str = "detect", search: tuple[Path, ...] = ()) -> None:
        for directory in search:
            if str(directory) not in sys.path:
                sys.path.insert(0, str(directory))
        try:
            loaded = importlib.import_module(module)
            self.function: Callable[[str, dict[str, Any]], Iterable[Any]] = getattr(loaded, function)
        except Exception as err:  # noqa: BLE001 - whatever the import raises is a policy error
            raise DetectorError(f"plugin {module}.{function}: {type(err).__name__}: {err}") from err
        if not callable(self.function):
            raise DetectorError(f"plugin {module}.{function} is not callable")

    def find(self, segment: Segment) -> list[Span]:
        context = {
            "scope": segment.scope,
            "path": segment.path,
            "files": segment.files,
            "tool": segment.tool,
            "kind": segment.kind,
        }
        spans = []
        for item in self.function(segment.text, context) or ():
            if isinstance(item, dict):
                start, end, note = int(item["start"]), int(item["end"]), str(item.get("note", ""))
            else:
                start, end, note = int(item[0]), int(item[1]), (str(item[2]) if len(item) > 2 else "")
            if not 0 <= start < end <= len(segment.text):
                raise ValueError(f"plugin returned a span outside the text: {start}..{end}")
            spans.append(Span(start, end, note))
        return spans
