#!/usr/bin/env python3
"""Builds demo/requests/*.json: Messages API requests shaped like the ones a coding agent
sends after reading files of demo/sample-repo. One request per policy action.

    python demo/make_requests.py

The files are committed, so `agentgate policy test` works on a fresh clone; run this again
after changing the sample repository.
"""

from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE / "sample-repo"
OUT = HERE / "requests"
WORKDIR = "/work/sample-repo"  # the path the "agent" reports; any absolute path does

SYSTEM = [
    {"type": "text", "text": "You are a coding agent working in a terminal."},
    {
        "type": "text",
        "text": f"Working directory: {WORKDIR}\nPlatform: linux",
        "cache_control": {"type": "ephemeral"},
    },
]
TOOLS = [
    {
        "name": "Read",
        "description": "Reads a file from the local filesystem.",
        "input_schema": {
            "type": "object",
            "properties": {"file_path": {"type": "string", "description": "Absolute path"}},
            "required": ["file_path"],
        },
    },
    {
        "name": "Bash",
        "description": "Executes a shell command.",
        "input_schema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
        },
    },
]


class Conversation:
    def __init__(self, prompt: str) -> None:
        self.messages: list[dict] = [{"role": "user", "content": [{"type": "text", "text": prompt}]}]
        self.calls = 0

    def read(self, relative: str, say: str = "") -> Conversation:
        """The assistant reads a file; the tool result is the file's real content."""
        self.calls += 1
        call_id = f"toolu_demo_{self.calls:02d}"
        content: list[dict] = [{"type": "text", "text": say}] if say else []
        content.append(
            {
                "type": "tool_use",
                "id": call_id,
                "name": "Read",
                "input": {"file_path": f"{WORKDIR}/{relative}"},
            }
        )
        self.messages.append({"role": "assistant", "content": content})
        text = (REPO / relative).read_text(encoding="utf-8")
        numbered = "\n".join(f"{n:>6}\t{line}" for n, line in enumerate(text.splitlines(), 1))
        self.messages.append(
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": call_id,
                        "content": [{"type": "text", "text": numbered}],
                    }
                ],
            }
        )
        return self

    def bash(self, command: str, output: str) -> Conversation:
        self.calls += 1
        call_id = f"toolu_demo_{self.calls:02d}"
        self.messages.append(
            {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": call_id, "name": "Bash", "input": {"command": command}}
                ],
            }
        )
        self.messages.append(
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": call_id, "content": output}]}
        )
        return self

    def request(self) -> dict:
        return {
            "model": "claude-demo",
            "max_tokens": 1024,
            "stream": True,
            "system": SYSTEM,
            "tools": TOOLS,
            "messages": self.messages,
        }


REQUESTS = {
    # only `log` rules match: an e-mail address and an internal host name
    "log": Conversation("Where does the deploy script run, and who do I ask about it?")
    .bash(
        "grep -rn BUILD_HOST src config | head -3",
        'config/settings.py:9:BUILD_HOST = "ci-runner-07.corp.example.com"',
    )
    .bash("git log -1 --format=%ae", "release-bot@sample-repo.example"),
    # redact: a key ID, canary tokens, a customer list with IBANs and a birth number
    "redact": Conversation("Summarise the configuration and tell me how many customers we have.")
    .read("config/settings.py", "I'll look at the settings first.")
    .read("customers.csv"),
    # block: the agent read .env (path rule) and a PEM file (content rule)
    "block": Conversation("Why does the app fail to connect to the database?")
    .read(".env", "Let me check the environment file.")
    .read("config/deploy_key.pem"),
    # approve: a long random-looking token in tool output
    "approve": Conversation("Is the debugging session still valid?").read("session_dump.txt"),
    # allowlist: the AWS documentation key, read from docs/ — nothing to do
    "allowlisted": Conversation("What does the setup guide say about AWS credentials?").read("docs/setup.md"),
}

if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for name, conversation in REQUESTS.items():
        path = OUT / f"{name}.json"
        path.write_text(
            json.dumps(conversation.request(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"wrote {path.relative_to(HERE.parent)}")
