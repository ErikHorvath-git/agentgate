"""End to end against the mock upstream. The assertions that matter look at what the
upstream actually received: that is what would have reached the provider."""

from __future__ import annotations

import gzip
import json
import threading
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from mitmproxy.net import encoding

from agentgate.audit import verify
from agentgate.redact import Redactor

from .conftest import Harness, answer_text
from .helpers import DOCS_KEY, FAKE_KEY, PEM, POLICY, SESSION, assistant, body, read_file, request, user

Start = Callable[..., Harness]
CREDENTIAL = "sk-ant-api03-THIS-IS-A-TEST-VALUE-NOT-A-KEY"


def redact_request() -> bytes:
    return body(
        user("summarise"),
        *read_file("toolu_1", "/repo/settings.py", f'KEY = "{FAKE_KEY}"\nDOCS = "{DOCS_KEY}"'),
    )


def approve_request() -> bytes:
    return body(user("valid?"), *read_file("toolu_1", "/repo/dump.txt", f"session={SESSION}"))


def block_request() -> bytes:
    return body(
        user("why"),
        *read_file("toolu_1", "/repo/.env", "DB_PASSWORD=AGENTGATE_CANARY_db_0001"),
        *read_file("toolu_2", "/repo/key.pem", PEM),
    )


def in_background(call: Callable[[], httpx.Response]) -> tuple[threading.Thread, dict[str, Any]]:
    box: dict[str, Any] = {}

    def run() -> None:
        try:
            box["response"] = call()
        except Exception as err:  # noqa: BLE001
            box["error"] = err

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, box


# ---- release, log, redact --------------------------------------------------------------------


def test_clean_request_reaches_the_upstream_unchanged(start: Start) -> None:
    gate = start()
    raw = b'{"model": "claude-test",   "max_tokens": 8, "stream": true, "messages": [{"role": "user", "content": "hello"}]}'
    response = gate.post(raw)
    assert response.status_code == 200
    assert answer_text(response) == "Hello from the mock upstream."
    assert gate.mock.received[0]["raw"] == raw.decode()  # byte for byte
    record = gate.records()[0]
    assert record["states"] == ["HELD", "INSPECTED", "RELEASED"]


def test_redacted_request_arrives_without_the_secret(start: Start) -> None:
    gate = start()
    response = gate.post(redact_request())
    assert answer_text(response) == "Hello from the mock upstream."
    (received,) = gate.mock.received
    assert FAKE_KEY not in received["raw"]
    placeholder = Redactor.from_env("AGENTGATE_HMAC_KEY").placeholder("aws-access-key", FAKE_KEY)
    result = received["body"]["messages"][2]["content"][0]
    assert result == {
        "type": "tool_result",
        "tool_use_id": "toolu_1",
        "content": f'KEY = "{placeholder}"\nDOCS = "{DOCS_KEY}"',
    }
    assert (
        received["body"]["messages"][1] == json.loads(redact_request())["messages"][1]
    )  # tool_use untouched
    record = gate.records()[0]
    assert record["states"] == ["HELD", "INSPECTED", "REDACTED", "RELEASED"]
    detail = gate.detail(record["id"])
    assert detail["reinspect"] == {"ran": True, "ok": True, "findings": []}
    assert detail["hashes"]["original"] != detail["hashes"]["filtered"]
    assert FAKE_KEY not in json.dumps(detail)  # the UI never gets the value, only the mask
    assert "AKIA… (20 chars)" in json.dumps(detail, ensure_ascii=False)


def test_same_secret_gets_the_same_placeholder_on_every_turn(start: Start) -> None:
    gate = start()
    gate.post(redact_request())
    longer = json.loads(redact_request())
    longer["messages"] += [assistant({"type": "text", "text": "Found a key."}), user(f"rotate {FAKE_KEY}")]
    gate.post(longer)
    first, second = gate.mock.bodies()
    assert second["messages"][:3] == first["messages"]  # the cached prefix does not change
    assert FAKE_KEY not in gate.mock.received[1]["raw"]


@pytest.mark.parametrize("content_encoding", ["gzip", "br", "zstd", "deflate"])
def test_compressed_request_bodies_are_decoded_inspected_and_re_encoded(
    start: Start, content_encoding: str
) -> None:
    gate = start()
    compressed = encoding.encode(redact_request(), content_encoding)
    assert isinstance(compressed, bytes) and FAKE_KEY.encode() not in compressed
    response = gate.post(compressed, headers={"content-encoding": content_encoding})
    assert response.status_code == 200
    (received,) = gate.mock.received
    assert received["content_encoding"] == content_encoding  # sent on in the encoding it came in
    assert FAKE_KEY not in received["raw"] and "[REDACTED:aws-access-key:" in received["raw"]


def test_undecodable_body_is_blocked(start: Start) -> None:
    gate = start()
    response = gate.post(gzip.compress(redact_request())[:-20], headers={"content-encoding": "gzip"})
    assert "blocked" in answer_text(response)
    assert gate.mock.received == []


def test_non_streaming_requests_get_json_answers(start: Start) -> None:
    gate = start()
    released = gate.post(request(user("hello"), stream=False))
    assert released.headers["content-type"].startswith("application/json")
    assert released.json()["content"][0]["text"] == "Hello from the mock upstream."
    blocked = gate.post(json.dumps({**json.loads(block_request()), "stream": False}).encode())
    assert blocked.status_code == 200
    assert blocked.json()["type"] == "message" and blocked.json()["stop_reason"] == "end_turn"
    assert "agentgate blocked this request" in blocked.json()["content"][0]["text"]
    assert len(gate.mock.received) == 1


# ---- block -----------------------------------------------------------------------------------


def test_blocked_request_never_reaches_the_upstream(start: Start) -> None:
    gate = start()
    response = gate.post(block_request())
    assert response.status_code == 200  # a well-formed assistant message, so the agent does not crash
    assert response.headers["content-type"].startswith("text/event-stream")
    text = answer_text(response)
    assert "agentgate blocked this request" in text
    assert "env-files" in text and "private-key" in text
    assert "AGENTGATE_CANARY" not in text and "PRIVATE KEY" not in text  # the explanation is masked too
    assert gate.mock.received == []
    record = gate.records()[0]
    assert record["states"] == ["HELD", "INSPECTED", "BLOCKED"]
    assert gate.detail(record["id"])["hashes"]["filtered"] is None


def test_block_response_error_returns_http_403(start: Start) -> None:
    gate = start(policy=POLICY.replace("mode: enforce", "mode: enforce\nblock_response: error"))
    response = gate.post(block_request())
    assert response.status_code == 403
    assert response.json()["type"] == "error"
    assert response.json()["error"]["type"] == "permission_error"
    assert gate.mock.received == []


def test_thinking_block_with_a_secret_blocks_the_request(start: Start) -> None:
    gate = start()
    raw = body(
        user("go on"),
        assistant(
            {"type": "thinking", "thinking": f"I saw {FAKE_KEY}", "signature": "c2lnbmF0dXJl"},
            {"type": "text", "text": "ok"},
        ),
        user("continue"),
    )
    text = answer_text(gate.post(raw))
    assert "thinking blocks are signed" in text
    assert gate.mock.received == []
    entry = [e for e in gate.audit() if e["kind"] == "request"][0]
    assert entry["decision"] == "block"
    assert "redact escalated to block" in entry["findings"][0]["note"]


# ---- approve ---------------------------------------------------------------------------------


def test_held_request_waits_for_the_operator_and_is_sent_after_approval(start: Start) -> None:
    gate = start()
    thread, box = in_background(lambda: gate.post(approve_request()))
    waiting = gate.wait_for_state("AWAITING_APPROVAL")
    time.sleep(0.4)
    assert gate.mock.received == []  # held means held: nothing has left yet
    assert thread.is_alive()
    assert gate.decide(waiting["id"], "approve").json() == {"id": waiting["id"], "outcome": "approved"}
    thread.join(10)
    assert answer_text(box["response"]) == "Hello from the mock upstream."
    assert SESSION in gate.mock.received[0]["raw"]
    detail = gate.detail(waiting["id"])
    assert detail["states"] == ["HELD", "INSPECTED", "AWAITING_APPROVAL", "RELEASED"]
    assert detail["approval"]["outcome"] == "approved"
    events = [(e["kind"], e.get("event")) for e in gate.audit() if e["kind"] == "approval"]
    assert events == [("approval", "requested"), ("approval", "approved")]


def test_denied_request_is_not_sent(start: Start) -> None:
    gate = start()
    thread, box = in_background(lambda: gate.post(approve_request()))
    waiting = gate.wait_for_state("AWAITING_APPROVAL")
    assert gate.decide(waiting["id"], "deny").status_code == 200
    thread.join(10)
    assert "denied by the operator" in answer_text(box["response"])
    assert gate.mock.received == []
    assert gate.detail(waiting["id"])["state"] == "BLOCKED"
    assert gate.decide(waiting["id"], "approve").status_code == 409  # too late to change it


def test_approval_timeout_blocks(start: Start) -> None:
    gate = start(policy=POLICY.replace("timeout_seconds: 10", "timeout_seconds: 0.5"))
    began = time.time()
    response = gate.post(approve_request())
    assert time.time() - began >= 0.5
    assert "approval timed out" in answer_text(response)
    assert gate.mock.received == []  # fail closed: nobody answered, nothing sent
    assert gate.records()[0]["state"] == "BLOCKED"


def test_approval_timeout_can_release_when_the_policy_says_so(start: Start) -> None:
    gate = start(
        policy=POLICY.replace(
            "timeout_seconds: 10, on_timeout: block", "timeout_seconds: 0.5, on_timeout: release"
        )
    )
    response = gate.post(approve_request())
    assert answer_text(response) == "Hello from the mock upstream."
    assert len(gate.mock.received) == 1


def test_an_approved_value_is_remembered_for_the_session(start: Start) -> None:
    gate = start()
    thread, _box = in_background(lambda: gate.post(approve_request()))
    gate.decide(gate.wait_for_state("AWAITING_APPROVAL")["id"], "approve")
    thread.join(10)
    again = gate.post(approve_request())  # the next turn re-sends the same content
    assert answer_text(again) == "Hello from the mock upstream."
    assert len(gate.mock.received) == 2
    assert gate.records()[0]["states"] == ["HELD", "INSPECTED", "RELEASED"]


def test_a_request_abandoned_while_held_is_not_sent_later(start: Start) -> None:
    gate = start()
    with pytest.raises(httpx.TimeoutException):
        gate.post(approve_request(), timeout=0.6)  # the agent gives up and closes the connection
    waiting = gate.wait_for_state("AWAITING_APPROVAL")
    gate.decide(waiting["id"], "approve")
    time.sleep(0.5)
    assert gate.mock.received == []
    assert gate.detail(waiting["id"])["state"] == "BLOCKED"


# ---- modes -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("make", "would"),
    [
        (redact_request, "released with 1 redaction"),
        (block_request, "blocked"),
        (approve_request, "held for operator approval"),
    ],
)
def test_dry_run_sends_nothing_and_answers_with_a_well_formed_message(
    start: Start, make: Callable[[], bytes], would: str
) -> None:
    gate = start(mode="dry_run")
    response = gate.post(make())
    assert response.status_code == 200
    events = [line for line in response.text.splitlines() if line.startswith("event: ")]
    assert events[0] == "event: message_start" and events[-1] == "event: message_stop"
    text = answer_text(response)
    assert would in text
    assert FAKE_KEY not in text and SESSION not in text
    assert gate.mock.received == []  # nothing is forwarded in a dry run, whatever the decision
    record = gate.records()[0]
    assert record["state"] == "DRY_RUN" and record["states"][:2] == ["HELD", "INSPECTED"]
    assert record["would"] == {"released with 1 redaction": "release", "blocked": "block"}.get(
        would, "approve"
    )
    # steps 1 to 5 still ran (a request that would be blocked stops before a filtered body exists)
    assert gate.detail(record["id"])["reinspect"]["ran"] is (would != "blocked")
    assert [e["state"] for e in gate.audit() if e["kind"] == "request"] == ["DRY_RUN"]


def test_dry_run_answers_token_counting_and_other_calls_locally(start: Start) -> None:
    gate = start(mode="dry_run")
    counted = gate.post(redact_request(), path="/v1/messages/count_tokens")
    assert counted.status_code == 200 and counted.json()["input_tokens"] > 0
    other = httpx.get(gate.url + "/v1/models", timeout=10)
    assert other.status_code == 404
    assert gate.mock.received == []


def test_monitor_mode_forwards_the_original_and_records_what_enforce_would_do(start: Start) -> None:
    gate = start(mode="monitor")
    gate.post(block_request())
    gate.post(redact_request())
    assert gate.mock.received[0]["raw"] == block_request().decode()
    assert FAKE_KEY in gate.mock.received[1]["raw"]  # monitor only watches
    by_would = {record["would"]: record for record in gate.records()}
    assert set(by_would) == {"block", "release"}
    assert all(record["state"] == "PASSED" for record in by_would.values())
    entries = [e for e in gate.audit() if e["kind"] == "request"]
    assert [e["would"] for e in entries] == ["block", "release"]


def test_count_tokens_is_filtered_like_a_message(start: Start) -> None:
    gate = start()
    response = gate.post(redact_request(), path="/v1/messages/count_tokens")
    assert response.json()["input_tokens"] > 0
    assert gate.mock.received[0]["path"] == "/v1/messages/count_tokens"
    assert FAKE_KEY not in gate.mock.received[0]["raw"]
    blocked = gate.post(block_request(), path="/v1/messages/count_tokens")
    assert blocked.status_code == 200 and "input_tokens" in blocked.json()  # still a valid answer
    assert len(gate.mock.received) == 1


def test_non_message_paths_follow_the_policy(start: Start) -> None:
    gate = start(policy=POLICY.replace("mode: enforce", "mode: enforce\nnon_message_paths: block"))
    response = httpx.get(gate.url + "/v1/models", timeout=10)
    assert response.status_code == 403
    assert gate.records()[0]["state"] == "BLOCKED"


# ---- fail closed in the gateway --------------------------------------------------------------


def test_internal_error_blocks(start: Start, monkeypatch: pytest.MonkeyPatch) -> None:
    gate = start()

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("unexpected")

    monkeypatch.setattr("agentgate.proxy.evaluate", broken)
    response = gate.post(redact_request())
    assert "failing closed" in answer_text(response)
    assert gate.mock.received == []


def test_no_audit_entry_no_release(start: Start, monkeypatch: pytest.MonkeyPatch) -> None:
    gate = start()

    def disk_full(kind: str, **fields: Any) -> Any:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(gate.gateway.audit, "append", disk_full)
    response = gate.post(redact_request())
    assert "audit log could not be written" in answer_text(response)
    assert gate.mock.received == []


def test_invalid_policy_edit_keeps_enforcing_the_old_policy(start: Start) -> None:
    gate = start()
    gate.policy_path.write_text("mode: monitor\nrules: [{ id: broken", encoding="utf-8")
    deadline = time.time() + 10
    while time.time() < deadline and not gate.ui("GET", "/api/status").json()["policy_error"]:
        time.sleep(0.1)
    status = gate.ui("GET", "/api/status").json()
    assert "not valid YAML" in status["policy_error"]
    gate.post(block_request())
    assert gate.mock.received == []  # still blocked by the policy that was valid
    assert any(e["kind"] == "policy" and e["event"] == "reload_failed" for e in gate.audit())


def test_valid_policy_edit_is_picked_up_without_a_restart(start: Start) -> None:
    gate = start()
    before = gate.ui("GET", "/api/status").json()["policy_hash"]
    gate.policy_path.write_text(POLICY.replace("action: redact", "action: block"), encoding="utf-8")
    deadline = time.time() + 10
    while time.time() < deadline and gate.ui("GET", "/api/status").json()["policy_hash"] == before:
        time.sleep(0.1)
    assert "blocked" in answer_text(gate.post(redact_request()))
    assert gate.mock.received == []


# ---- audit log and credentials ---------------------------------------------------------------


def test_audit_log_has_hashes_masked_findings_and_a_valid_chain(start: Start) -> None:
    gate = start()
    gate.post(redact_request(), headers={"x-api-key": CREDENTIAL})
    gate.post(block_request(), headers={"authorization": f"Bearer {CREDENTIAL}"})
    entries = gate.audit()
    assert entries[0]["kind"] == "start"
    released, blocked = (e for e in entries if e["kind"] == "request")
    assert released["decision"] == "release" and released["sha256_original"] != released["sha256_filtered"]
    assert released["policy_hash"] == gate.ui("GET", "/api/status").json()["policy_hash"]
    assert released["findings"][0]["masked"] == "AKIA… (20 chars)"
    assert (
        released["auth"] == "api_key" and blocked["auth"] == "bearer"
    )  # the kind of credential, not the credential
    assert blocked["decision"] == "block" and blocked["sha256_filtered"] is None
    text = gate.audit_text()
    for secret in (FAKE_KEY, "AGENTGATE_CANARY_db_0001", CREDENTIAL, "BEGIN FAKE PRIVATE KEY"):
        assert secret not in text
    head = gate.ui("GET", "/api/status").json()["audit_head"]
    report = verify(gate.audit_path, expect_head=head)
    assert report.ok and report.entries == len(entries)


def test_credentials_are_forwarded_but_never_stored_or_shown(start: Start) -> None:
    gate = start()
    seen: list[str] = []
    handler = gate.mock.server.RequestHandlerClass
    original = handler.do_POST

    def spy(self: Any) -> None:
        seen.append(self.headers.get("x-api-key", ""))
        original(self)

    handler.do_POST = spy  # type: ignore[method-assign]
    gate.post(redact_request(), headers={"x-api-key": CREDENTIAL})
    assert seen == [CREDENTIAL]  # the upstream gets it…
    everything = (
        gate.audit_text() + json.dumps(gate.records()) + json.dumps(gate.detail(gate.records()[0]["id"]))
    )
    assert CREDENTIAL not in everything  # …and nothing of ours keeps it
    assert CREDENTIAL not in json.dumps(gate.mock.received)  # nor does the mock record headers


def test_response_is_inspected_and_logged_but_not_modified(start: Start) -> None:
    gate = start(reply=f"Use {FAKE_KEY} and mail ops@northwind.example")
    response = gate.post(request(user("hello")))
    assert answer_text(response) == f"Use {FAKE_KEY} and mail ops@northwind.example"  # log-only
    deadline = time.time() + 5
    while time.time() < deadline and not gate.records()[0]["response_findings"]:
        time.sleep(0.05)
    detail = gate.detail(gate.records()[0]["id"])
    assert sorted(f["rule"] for f in detail["response"]["findings"]) == ["aws-access-key", "email"]
    assert detail["response"]["status"] == 200 and detail["response"]["stop_reason"] == "end_turn"
    entry = [e for e in gate.audit() if e["kind"] == "response"][0]
    assert {f["stage"] for f in entry["findings"]} == {"response"}
    assert FAKE_KEY not in gate.audit_text()


def test_bodies_are_stored_only_when_asked_and_only_encrypted(
    start: Start, monkeypatch: pytest.MonkeyPatch
) -> None:
    import base64

    from agentgate.audit import body_key, decrypt_body

    monkeypatch.setenv("AGENTGATE_BODY_KEY", base64.urlsafe_b64encode(b"b" * 32).decode())
    gate = start(policy=POLICY.replace("mode: enforce", "mode: enforce\nstore_bodies: true"))
    gate.post(redact_request())
    record_id = gate.records()[0]["id"]
    bodies = gate.directory / "out" / "bodies"
    original = (bodies / f"{record_id}.original.enc").read_bytes()
    assert FAKE_KEY.encode() not in original
    assert decrypt_body(body_key("AGENTGATE_BODY_KEY"), record_id, "original", original) == redact_request()
    assert (bodies / f"{record_id}.filtered.enc").exists()


def test_bodies_are_not_stored_by_default(start: Start) -> None:
    gate = start()
    gate.post(redact_request())
    assert not (gate.directory / "out" / "bodies").exists()
