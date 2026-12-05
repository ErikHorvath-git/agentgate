"""Walks an Anthropic Messages API request.

The walker turns a request into *segments*: every string the request carries, with its JSON
path, its scope and whether it may be modified. Detectors only ever see segments, and
redaction only ever writes back through a segment, so the structure of the request (block
order, ids, non-string values, unknown keys) cannot be changed by accident.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

# scope labels a rule can name
SCOPES = (
    "system",
    "tools",
    "user_text",
    "assistant_text",
    "tool_use_input",
    "tool_result",
    "image",
    "document",
    "request",
)
TEXT_SCOPES = SCOPES[:6] + ("document",)

# keys whose string values are identifiers, signatures or binary payloads, never prose
_SKIP_KEYS = frozenset(
    {"type", "id", "tool_use_id", "signature", "data", "media_type", "cache_control", "role"}
)
# tool inputs that name a file
_PATH_KEYS = ("file_path", "path", "notebook_path", "filename", "file", "filepath", "target_file")
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass
class Segment:
    """One string of the request (or, for kind == "meta", a description of a binary block)."""

    path: str
    scope: str
    text: str
    mutable: bool = True
    kind: str = "text"  # text | thinking | meta
    files: tuple[str, ...] = ()  # file paths the surrounding tool call names
    tool: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)
    _container: Any = field(default=None, repr=False, compare=False)
    _key: Any = field(default=None, repr=False, compare=False)

    def write(self, text: str) -> None:
        """Replaces the string in the parsed request. Only ever called for mutable segments."""
        if not self.mutable or self._container is None:
            raise ValueError(f"{self.path} must not be modified")
        self._container[self._key] = text
        self.text = text


@dataclass
class RequestInfo:
    """Facts about a request that are safe to show and log (no content)."""

    model: str = ""
    stream: bool = False
    messages: int = 0
    tools: int = 0
    max_tokens: int | None = None
    bytes: int = 0
    blocks: dict[str, int] = field(default_factory=dict)


def _join(path: str, key: str | int) -> str:
    if isinstance(key, int):
        return f"{path}[{key}]"
    if _IDENT.match(key):
        return f"{path}.{key}" if path else key
    return f'{path}["{key}"]'


def _leaves(obj: Any, path: str) -> Iterator[tuple[Any, Any, str, str]]:
    """Every string leaf below obj as (container, key, path, value)."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in _SKIP_KEYS:
                continue
            if isinstance(value, str):
                yield obj, key, _join(path, key), value
            else:
                yield from _leaves(value, _join(path, key))
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            if isinstance(value, str):
                yield obj, i, _join(path, i), value
            else:
                yield from _leaves(value, _join(path, i))


def _looks_like_path(token: str) -> bool:
    return bool(token) and len(token) < 512 and ("/" in token or "." in token) and not token.startswith("-")


def paths_in_tool_input(tool_input: Any) -> tuple[str, ...]:
    """File paths a tool call names: the usual path keys, and path-like words of a shell command."""
    found: list[str] = []
    if not isinstance(tool_input, dict):
        return ()
    for key in _PATH_KEYS:
        value = tool_input.get(key)
        if isinstance(value, str) and value:
            found.append(value)
    for key in ("command", "cmd", "script"):
        command = tool_input.get(key)
        if not isinstance(command, str):
            continue
        try:
            tokens = shlex.split(command, comments=False, posix=True)
        except ValueError:  # unbalanced quotes: fall back to whitespace
            tokens = command.split()
        for token in tokens:
            for part in re.split(r"[=<>|;&()]+", token):
                part = part.strip("'\"`,:")
                if _looks_like_path(part):
                    found.append(part)
    seen: dict[str, None] = dict.fromkeys(found[:64])
    return tuple(seen)


def _binary_meta(block: dict[str, Any]) -> dict[str, Any]:
    source = block.get("source") if isinstance(block.get("source"), dict) else {}
    assert isinstance(source, dict)
    data = source.get("data")
    kind = str(source.get("type", ""))
    size = (
        len(data) * 3 // 4
        if kind == "base64" and isinstance(data, str)
        else (len(data.encode()) if isinstance(data, str) else 0)
    )
    return {
        "media_type": str(source.get("media_type", "")),
        "source": kind,
        "bytes": size,
        "url": str(source.get("url", "")),
    }


def _meta_text(meta: dict[str, Any]) -> str:
    text = f"media_type={meta['media_type'] or 'unknown'} source={meta['source'] or 'unknown'} bytes={meta['bytes']}"
    return text + (f" url={meta['url']}" if meta["url"] else "")


class _Walker:
    def __init__(self, doc: dict[str, Any], raw_bytes: int) -> None:
        self.doc = doc
        self.segments: list[Segment] = []
        self.info = RequestInfo(bytes=raw_bytes)
        self.tool_calls: dict[str, tuple[str, tuple[str, ...]]] = {}

    def add(self, container: Any, key: Any, path: str, scope: str, text: str, **extra: Any) -> None:
        self.segments.append(
            Segment(path=path, scope=scope, text=text, _container=container, _key=key, **extra)
        )

    def count(self, block_type: str) -> None:
        self.info.blocks[block_type] = self.info.blocks.get(block_type, 0) + 1

    def run(self) -> None:
        doc = self.doc
        info = self.info
        info.model = str(doc.get("model", ""))
        info.stream = bool(doc.get("stream", False))
        info.max_tokens = doc.get("max_tokens") if isinstance(doc.get("max_tokens"), int) else None
        self.segments.append(
            Segment(
                path="$",
                scope="request",
                text=f"request_bytes={info.bytes}",
                mutable=False,
                kind="meta",
                meta={"bytes": info.bytes},
            )
        )
        messages = doc.get("messages") if isinstance(doc.get("messages"), list) else []
        assert isinstance(messages, list)
        info.messages = len(messages)
        # first pass: which files does each tool call name? (results refer back by id)
        for message in messages:
            content = message.get("content") if isinstance(message, dict) else None
            for block in content if isinstance(content, list) else []:
                if (
                    isinstance(block, dict)
                    and "tool_use" in str(block.get("type", ""))
                    and isinstance(block.get("id"), str)
                ):
                    self.tool_calls[block["id"]] = (
                        str(block.get("name", "")),
                        paths_in_tool_input(block.get("input")),
                    )

        system = doc.get("system")
        if isinstance(system, str):
            self.add(doc, "system", "system", "system", system)
        elif isinstance(system, list):
            for i, block in enumerate(system):
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    self.add(block, "text", f"system[{i}].text", "system", block["text"])
                elif isinstance(block, str):
                    self.add(system, i, f"system[{i}]", "system", block)

        tools = doc.get("tools")
        if isinstance(tools, list):
            info.tools = len(tools)
            for container, key, path, value in _leaves(tools, "tools"):
                self.add(container, key, path, "tools", value)

        for i, message in enumerate(messages):
            if not isinstance(message, dict):
                continue
            role = "assistant" if message.get("role") == "assistant" else "user"
            text_scope = f"{role}_text"
            base = f"messages[{i}].content"
            content = message.get("content")
            if isinstance(content, str):
                self.add(message, "content", base, text_scope, content)
            elif isinstance(content, list):
                for j, block in enumerate(content):
                    self.block(content, j, block, f"{base}[{j}]", text_scope)

    def block(
        self,
        parent: list[Any],
        index: int,
        block: Any,
        path: str,
        text_scope: str,
        files: tuple[str, ...] = (),
        tool: str | None = None,
    ) -> None:
        """One content block. `text_scope` is the scope plain text gets here."""
        if isinstance(block, str):
            self.add(parent, index, path, text_scope, block, files=files, tool=tool)
            return
        if not isinstance(block, dict):
            return
        kind = str(block.get("type", ""))
        self.count(kind or "unknown")
        if kind == "text":
            if isinstance(block.get("text"), str):
                self.add(block, "text", f"{path}.text", text_scope, block["text"], files=files, tool=tool)
        elif kind == "thinking":
            # signed by the API: scanned, never modified
            if isinstance(block.get("thinking"), str):
                self.add(
                    block,
                    "thinking",
                    f"{path}.thinking",
                    "assistant_text",
                    block["thinking"],
                    mutable=False,
                    kind="thinking",
                )
        elif kind == "redacted_thinking":
            return  # opaque ciphertext
        elif kind in ("tool_use", "server_tool_use", "mcp_tool_use"):
            name, call_files = self.tool_calls.get(
                str(block.get("id")), (str(block.get("name", "")), paths_in_tool_input(block.get("input")))
            )
            for container, key, leaf_path, value in _leaves(block.get("input"), f"{path}.input"):
                self.add(container, key, leaf_path, "tool_use_input", value, files=call_files, tool=name)
        elif kind == "tool_result" or kind.endswith("_tool_result"):
            name, call_files = self.tool_calls.get(str(block.get("tool_use_id")), ("", ()))
            inner = block.get("content")
            if isinstance(inner, str):
                self.add(
                    block, "content", f"{path}.content", "tool_result", inner, files=call_files, tool=name
                )
            elif isinstance(inner, list):
                for k, child in enumerate(inner):
                    self.block(inner, k, child, f"{path}.content[{k}]", "tool_result", call_files, name)
            elif isinstance(inner, dict):
                for container, key, leaf_path, value in _leaves(inner, f"{path}.content"):
                    self.add(container, key, leaf_path, "tool_result", value, files=call_files, tool=name)
        elif kind in ("image", "document"):
            meta = _binary_meta(block)
            self.segments.append(
                Segment(
                    path=path,
                    scope=kind,
                    text=_meta_text(meta),
                    mutable=False,
                    kind="meta",
                    meta=meta,
                    files=files,
                    tool=tool,
                )
            )
            if kind == "document":
                source = block.get("source")
                if (
                    isinstance(source, dict)
                    and source.get("type") == "text"
                    and isinstance(source.get("data"), str)
                ):
                    self.add(
                        source,
                        "data",
                        f"{path}.source.data",
                        "document",
                        source["data"],
                        files=files,
                        tool=tool,
                    )
                elif isinstance(source, dict) and isinstance(source.get("content"), list):
                    for k, child in enumerate(source["content"]):
                        self.block(
                            source["content"],
                            k,
                            child,
                            f"{path}.source.content[{k}]",
                            "document",
                            files,
                            tool,
                        )
                for key in ("title", "context"):
                    if isinstance(block.get(key), str):
                        self.add(block, key, f"{path}.{key}", "document", block[key], files=files, tool=tool)
        else:
            # a block type this version does not know: its strings are still scanned
            for container, key, leaf_path, value in _leaves(block, path):
                self.add(container, key, leaf_path, text_scope, value, files=files, tool=tool)


def walk(doc: Any, raw_bytes: int = 0) -> tuple[list[Segment], RequestInfo]:
    """Segments and facts of a parsed Messages API request body."""
    if not isinstance(doc, dict):
        raise ValueError("the request body is not a JSON object")
    walker = _Walker(doc, raw_bytes)
    walker.run()
    return walker.segments, walker.info


def walk_response(content: list[dict[str, Any]]) -> list[Segment]:
    """Segments of an assistant message's content blocks (what the agent receives). Read-only."""
    walker = _Walker({}, 0)
    for j, block in enumerate(content):
        walker.block(content, j, block, f"response.content[{j}]", "assistant_text")
    for segment in walker.segments:
        segment.mutable = False
    return walker.segments
