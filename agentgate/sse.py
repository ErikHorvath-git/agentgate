"""Server-sent events of the Messages API: writing them, and rebuilding a message from them."""

from __future__ import annotations

import json
from typing import Any


def event(name: str, data: dict[str, Any]) -> bytes:
    return f"event: {name}\ndata: {json.dumps(data, ensure_ascii=False, separators=(',', ':'))}\n\n".encode()


def parse(stream: bytes) -> list[dict[str, Any]]:
    """The JSON payloads of an SSE byte stream, in order. Anything unparsable is skipped."""
    events = []
    for chunk in stream.replace(b"\r\n", b"\n").split(b"\n\n"):
        data = b"\n".join(line[5:].lstrip() for line in chunk.split(b"\n") if line.startswith(b"data:"))
        if not data:
            continue
        try:
            payload = json.loads(data)
        except ValueError:
            continue
        if isinstance(payload, dict):
            events.append(payload)
    return events


def assemble(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Rebuilds {content: [...], usage, stop_reason, model} from the events of one message."""
    blocks: dict[int, dict[str, Any]] = {}
    partial_json: dict[int, list[str]] = {}
    message: dict[str, Any] = {"content": [], "usage": {}, "stop_reason": None, "model": ""}
    for item in events:
        kind = item.get("type")
        if kind == "message_start":
            start = item.get("message") or {}
            message["model"] = start.get("model", "")
            message["usage"].update(start.get("usage") or {})
        elif kind == "content_block_start":
            blocks[int(item.get("index", 0))] = dict(item.get("content_block") or {})
        elif kind == "content_block_delta":
            index = int(item.get("index", 0))
            block = blocks.setdefault(index, {"type": "text", "text": ""})
            delta = item.get("delta") or {}
            if delta.get("type") == "text_delta":
                block["text"] = block.get("text", "") + str(delta.get("text", ""))
            elif delta.get("type") == "thinking_delta":
                block["thinking"] = block.get("thinking", "") + str(delta.get("thinking", ""))
            elif delta.get("type") == "input_json_delta":
                partial_json.setdefault(index, []).append(str(delta.get("partial_json", "")))
        elif kind == "message_delta":
            message["stop_reason"] = (item.get("delta") or {}).get("stop_reason")
            message["usage"].update(item.get("usage") or {})
        elif kind == "error":
            message["error"] = item.get("error")
    for index, parts in partial_json.items():
        text = "".join(parts)
        try:
            blocks[index]["input"] = json.loads(text) if text else {}
        except ValueError:
            blocks[index]["input"] = {"_unparsed": text}
    message["content"] = [blocks[index] for index in sorted(blocks)]
    return message
