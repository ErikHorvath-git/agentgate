"""The operator UI's API: what it shows, and who may press Approve."""

from __future__ import annotations

import asyncio
import json
import re

import pytest
from fastapi.testclient import TestClient

from agentgate.engine import evaluate
from agentgate.policy import policy_from_text
from agentgate.redact import Redactor
from agentgate.store import AWAITING, INSPECTED, Record, Store
from agentgate.ui.app import create_app

from .helpers import FAKE_KEY, POLICY, body, read_file, user

PORT = 8788
UI = {"x-agentgate-ui": "1"}


@pytest.fixture
def store() -> Store:
    store = Store()
    store.status.update(mode="enforce", policy_hash="ab" * 32)
    return store


@pytest.fixture
def client(store: Store) -> TestClient:
    return TestClient(create_app(store, PORT), base_url=f"http://127.0.0.1:{PORT}")


def add_record(store: Store, state: str = INSPECTED) -> Record:
    evaluation = evaluate(
        policy_from_text(POLICY),
        body(user("x"), *read_file("toolu_1", "/repo/s.py", f"KEY={FAKE_KEY}")),
        Redactor(b"u" * 32),
    )
    record = Record(id="01TESTRECORD", method="POST", path="/v1/messages", mode="enforce")
    record.findings = [f.public() for f in evaluation.findings]
    record.hunks = [
        {"path": h.path, "scope": h.scope, "rows": h.rows, "truncated": h.truncated} for h in evaluation.hunks
    ]
    record.move(state)
    store.add(record)
    return record


def test_page_and_api(client: TestClient, store: Store) -> None:
    add_record(store)
    page = client.get("/")
    assert page.status_code == 200 and "<title>agentgate</title>" in page.text
    listing = client.get("/api/requests").json()
    assert listing["status"]["mode"] == "enforce"
    assert listing["requests"][0]["counts"] == {"redact": 1}
    detail = client.get("/api/requests/01TESTRECORD").json()
    assert detail["findings"][0]["masked"] == "AKIA… (20 chars)"
    assert client.get("/api/requests/unknown").status_code == 404


def test_secret_values_never_reach_the_browser(client: TestClient, store: Store) -> None:
    add_record(store)
    payload = client.get("/api/requests").text + client.get("/api/requests/01TESTRECORD").text
    assert FAKE_KEY not in payload
    rows = client.get("/api/requests/01TESTRECORD").json()["hunks"][0]["rows"]
    changed = [row for row in rows if row.get("c")]
    assert changed[0]["l"] == "KEY=AKIA… (20 chars)"  # the "original" side of the diff is masked
    assert re.fullmatch(r"KEY=\[REDACTED:aws-access-key:[0-9a-f]{8}\]", changed[0]["r"])


def test_page_is_locked_down(client: TestClient) -> None:
    headers = client.get("/").headers
    policy = headers["content-security-policy"]
    assert "default-src 'none'" in policy and "frame-ancestors 'none'" in policy
    assert (
        "unsafe-inline" not in policy and "unsafe-eval" not in policy
    )  # only the page's own script, by hash
    assert headers["cache-control"] == "no-store"
    assert "access-control-allow-origin" not in headers


def test_foreign_host_header_is_refused(client: TestClient) -> None:
    # DNS rebinding: a page on evil.example resolving to 127.0.0.1 still sends its own Host
    assert client.get("/api/requests", headers={"host": "evil.example"}).status_code == 403
    assert client.get("/api/requests", headers={"host": f"evil.example:{PORT}"}).status_code == 403
    assert client.get("/api/requests", headers={"host": f"localhost:{PORT}"}).status_code == 200


@pytest.mark.parametrize(
    "headers",
    [
        {},  # a plain cross-site form post or fetch cannot add the custom header
        {"x-agentgate-ui": "1", "origin": "http://evil.example"},
        {"x-agentgate-ui": "1", "origin": "http://127.0.0.1:9999"},  # another local port is another origin
        {"origin": f"http://127.0.0.1:{PORT}"},
    ],
)
def test_approval_must_come_from_the_page(client: TestClient, store: Store, headers: dict[str, str]) -> None:
    add_record(store, AWAITING)
    assert client.post("/api/requests/01TESTRECORD/approve", headers=headers).status_code == 403


def test_only_waiting_requests_can_be_decided(client: TestClient, store: Store) -> None:
    add_record(store)  # INSPECTED, not waiting
    assert client.post("/api/requests/01TESTRECORD/approve", headers=UI).status_code == 409
    assert client.post("/api/requests/unknown/deny", headers=UI).status_code == 404


def test_decision_resolves_the_waiting_request() -> None:
    async def scenario() -> tuple[tuple[str, str], bool]:
        store = Store()
        record = Record(id="r1", method="POST", path="/v1/messages", mode="enforce")
        store.add(record)
        waiter = asyncio.create_task(store.wait("r1", 5))
        await asyncio.sleep(0)
        assert store.resolve("r1", "denied")
        outcome = await waiter
        return outcome, store.resolve("r1", "approved")  # a second decision has nothing to resolve

    outcome, second = asyncio.run(scenario())
    assert outcome == ("denied", "operator")
    assert second is False


def test_wait_times_out() -> None:
    async def scenario() -> tuple[str, str]:
        return await Store().wait("r1", 0.05)

    assert asyncio.run(scenario()) == ("timeout", "timeout")


def test_store_keeps_a_bounded_history() -> None:
    store = Store(limit=3)
    for n in range(5):
        store.add(Record(id=f"r{n}", method="POST", path="/v1/messages", mode="enforce"))
    assert [record["id"] for record in store.listing()] == ["r4", "r3", "r2"]
    assert json.dumps(store.listing())  # summaries are plain JSON
