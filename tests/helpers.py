"""Builders for Messages API request bodies used across the tests."""

from __future__ import annotations

import json
from typing import Any

from agentgate.messages import Segment

# An AWS-style key ID invented for the tests, and the one from the AWS documentation.
FAKE_KEY = "AKIAAGENTGATEFAKE001"
DOCS_KEY = "AKIAIOSFODNN7EXAMPLE"
# Not a key: the body is base64 for "FAKE". The header is assembled from two pieces so that
# secret scanners reading this repository do not take the fixture for key material.
_PEM_LABEL = "FAKE PRIVATE " + "KEY"
PEM = f"-----BEGIN {_PEM_LABEL}-----\nRkFLRQ==\n-----END {_PEM_LABEL}-----"
SESSION = "sess_0a1b2c3d4e5f"

POLICY = r"""
mode: enforce
approval: { timeout_seconds: 10, on_timeout: block }
rules:
  - id: aws-access-key
    detector: { type: regex, pattern: '\b(?:AKIA|ASIA)[0-9A-Z]{16}\b' }
    action: redact
  - id: private-key
    detector: { type: regex, pattern: '-----BEGIN [A-Z ]*PRIVATE KEY-----' }
    action: block
  - id: env-files
    detector: { type: path, globs: ['**/.env', '**/secrets/**'] }
    action: block
  - id: session-token
    detector: { type: regex, pattern: 'sess_[a-z0-9]{12}' }
    action: approve
  - id: email
    detector: { type: builtin, name: email }
    action: log
allowlist:
  - { rule: aws-access-key, value: AKIAIOSFODNN7EXAMPLE }
  - { rule: all, path_glob: 'docs/**' }
"""


def seg(text: str, scope: str = "tool_result", **extra: Any) -> Segment:
    return Segment(path="messages[0].content", scope=scope, text=text, **extra)


def user(text: str) -> dict[str, Any]:
    return {"role": "user", "content": [{"type": "text", "text": text}]}


def assistant(*blocks: dict[str, Any]) -> dict[str, Any]:
    return {"role": "assistant", "content": list(blocks)}


def tool_use(call_id: str, name: str, **tool_input: Any) -> dict[str, Any]:
    return {"type": "tool_use", "id": call_id, "name": name, "input": tool_input}


def tool_result(call_id: str, content: Any) -> dict[str, Any]:
    return {"role": "user", "content": [{"type": "tool_result", "tool_use_id": call_id, "content": content}]}


def read_file(call_id: str, path: str, content: str) -> list[dict[str, Any]]:
    """An assistant turn reading a file, and the tool result that carries its content."""
    return [assistant(tool_use(call_id, "Read", file_path=path)), tool_result(call_id, content)]


def request(*messages: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"model": "claude-test", "max_tokens": 64, "stream": True, "messages": list(messages), **extra}


def body(*messages: dict[str, Any], **extra: Any) -> bytes:
    return json.dumps(request(*messages, **extra)).encode()
