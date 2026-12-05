"""Answers the gateway gives itself, in the Messages API's own format.

When a request is blocked or the gateway runs in dry-run mode nothing is forwarded, but the
agent still needs a well-formed answer, or it would retry or crash.
"""

from __future__ import annotations

import json
from typing import Any

from . import sse

JSON_HEADERS = {"content-type": "application/json", "x-agentgate": "synthetic"}
SSE_HEADERS = {
    "content-type": "text/event-stream; charset=utf-8",
    "cache-control": "no-cache",
    "x-agentgate": "synthetic",
}


def _usage(text: str) -> dict[str, int]:
    return {
        "input_tokens": 0,
        "output_tokens": max(1, len(text) // 4),
        "cache_creation_input_tokens": 0,
        "cache_read_input_tokens": 0,
    }


def message_json(request_id: str, model: str, text: str) -> bytes:
    body = {
        "id": f"msg_agentgate_{request_id}",
        "type": "message",
        "role": "assistant",
        "model": model or "agentgate",
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": _usage(text),
    }
    return json.dumps(body, ensure_ascii=False).encode()


def message_sse(request_id: str, model: str, text: str) -> bytes:
    usage = _usage(text)
    start: dict[str, Any] = {
        "id": f"msg_agentgate_{request_id}",
        "type": "message",
        "role": "assistant",
        "model": model or "agentgate",
        "content": [],
        "stop_reason": None,
        "stop_sequence": None,
        "usage": {**usage, "output_tokens": 1},
    }
    out = [
        sse.event("message_start", {"type": "message_start", "message": start}),
        sse.event(
            "content_block_start",
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        ),
        sse.event("ping", {"type": "ping"}),
    ]
    for at in range(0, len(text), 400):
        out.append(
            sse.event(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": text[at : at + 400]},
                },
            )
        )
    out += [
        sse.event("content_block_stop", {"type": "content_block_stop", "index": 0}),
        sse.event(
            "message_delta",
            {
                "type": "message_delta",
                "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                "usage": {"output_tokens": usage["output_tokens"]},
            },
        ),
        sse.event("message_stop", {"type": "message_stop"}),
    ]
    return b"".join(out)


def error_json(kind: str, message: str) -> bytes:
    return json.dumps(
        {"type": "error", "error": {"type": kind, "message": message}}, ensure_ascii=False
    ).encode()


def count_tokens_json(body_bytes: int) -> bytes:
    """A rough local estimate for /v1/messages/count_tokens when nothing may be forwarded."""
    return json.dumps({"input_tokens": max(1, body_bytes // 4)}).encode()


def explain(
    header: str, request_id: str, reasons: list[str], findings: list[dict[str, Any]], footer: str = ""
) -> str:
    """The text the agent's user reads: what matched where, never the matched values."""
    lines = [header]
    if reasons:
        lines += ["", *(f"- {reason}" for reason in reasons)]
    shown = [f for f in findings if f["action"] != "log"][:12] or findings[:12]
    if shown:
        lines += ["", "Findings (values masked):"]
        lines += [
            f"- `{f['rule']}` → {f['action']} in {f['scope']} at `{f['path']}`: {f['masked']}"
            + (f" ({f['note']})" if f.get("note") else "")
            for f in shown
        ]
        if len(findings) > len(shown):
            lines.append(f"- … and {len(findings) - len(shown)} more")
    lines += [
        "",
        f"Request `{request_id}` — details in the agentgate operator UI and the audit log."
        + (f" {footer}" if footer else ""),
    ]
    return "\n".join(lines)
