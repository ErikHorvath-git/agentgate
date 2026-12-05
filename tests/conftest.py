"""A running gateway for the integration tests: mock upstream ← gateway ← test client."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from agentgate import sse
from agentgate.mock_upstream import MockUpstream
from agentgate.proxy import Gateway, Settings

from .helpers import POLICY


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def wait_for_port(port: int, timeout: float = 15) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as probe:
            probe.settimeout(0.2)
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise RuntimeError(f"nothing listens on port {port}")


class Harness:
    def __init__(
        self,
        directory: Path,
        policy: str,
        mode: str | None = None,
        reply: str = "Hello from the mock upstream.",
    ) -> None:
        self.directory = directory
        self.mock = MockUpstream(reply=reply).start()
        self.policy_path = directory / "policy.yaml"
        self.policy_path.write_text(policy, encoding="utf-8")
        self.audit_path = directory / "out" / "audit.jsonl"
        self.port, self.ui_port = free_port(), free_port()
        self.url, self.ui_url = f"http://127.0.0.1:{self.port}", f"http://127.0.0.1:{self.ui_port}"
        self.gateway = Gateway(
            Settings(
                policy=self.policy_path,
                listen_port=self.port,
                upstream=self.mock.url,
                ui_port=self.ui_port,
                audit=self.audit_path,
                mode=mode,
                state_dir=directory / "out" / ".mitmproxy",
            )
        )
        self.loop: asyncio.AbstractEventLoop | None = None
        self.error: BaseException | None = None
        self.thread = threading.Thread(target=self._run, name="gateway", daemon=True)
        self.thread.start()
        wait_for_port(self.port)
        wait_for_port(self.ui_port)

    def _run(self) -> None:
        async def main() -> None:
            self.loop = asyncio.get_running_loop()
            await self.gateway.serve()

        try:
            asyncio.run(main())
        except BaseException as err:  # noqa: BLE001 - reported by stop()
            self.error = err

    def stop(self) -> None:
        if self.loop is not None:
            self.loop.call_soon_threadsafe(self.gateway.stop)
        self.thread.join(15)
        self.mock.stop()
        if self.error is not None:
            raise self.error

    # ---- the agent's side
    def post(
        self,
        body: bytes | dict[str, Any],
        path: str = "/v1/messages",
        headers: dict[str, str] | None = None,
        timeout: float = 30,
    ) -> httpx.Response:
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        return httpx.post(
            self.url + path,
            content=raw,
            headers={"content-type": "application/json", **(headers or {})},
            timeout=timeout,
        )

    # ---- the operator's side
    def ui(self, method: str, path: str, headers: dict[str, str] | None = None) -> httpx.Response:
        return httpx.request(method, self.ui_url + path, headers=headers, timeout=10)

    def records(self) -> list[dict[str, Any]]:
        listing: list[dict[str, Any]] = self.ui("GET", "/api/requests").json()["requests"]
        return listing

    def detail(self, record_id: str) -> dict[str, Any]:
        detail: dict[str, Any] = self.ui("GET", f"/api/requests/{record_id}").json()
        return detail

    def wait_for_state(self, state: str, timeout: float = 10) -> dict[str, Any]:
        deadline = time.time() + timeout
        while time.time() < deadline:
            for record in self.records():
                if record["state"] == state:
                    return record
            time.sleep(0.05)
        raise AssertionError(f"no request reached {state}: {[r['state'] for r in self.records()]}")

    def decide(self, record_id: str, verb: str) -> httpx.Response:
        return self.ui("POST", f"/api/requests/{record_id}/{verb}", headers={"x-agentgate-ui": "1"})

    # ---- evidence
    def audit(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.audit_path.read_text(encoding="utf-8").splitlines()]

    def audit_text(self) -> str:
        return self.audit_path.read_text(encoding="utf-8")


def answer_text(response: httpx.Response) -> str:
    """The assistant text of a Messages API answer, streamed or not."""
    if "text/event-stream" in response.headers.get("content-type", ""):
        message = sse.assemble(sse.parse(response.content))
    else:
        message = response.json()
    return "".join(block.get("text", "") for block in message["content"] if block.get("type") == "text")


@pytest.fixture
def start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., Harness]]:
    """start(policy=…, mode=…, reply=…) → a running gateway in front of a mock upstream."""
    monkeypatch.setenv("AGENTGATE_HMAC_KEY", "test-key")
    running: list[Harness] = []

    def factory(
        policy: str = POLICY, mode: str | None = None, reply: str = "Hello from the mock upstream."
    ) -> Harness:
        harness = Harness(tmp_path, policy, mode, reply)
        running.append(harness)
        return harness

    yield factory
    for harness in running:
        harness.stop()
