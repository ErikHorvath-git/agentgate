"""The pipeline without the proxy: inspect, filter, re-inspect, and every fail-closed path."""

from __future__ import annotations

import json
from typing import Any

import pytest

from agentgate import engine
from agentgate.engine import evaluate, inspect_response, strictest
from agentgate.policy import policy_from_text
from agentgate.redact import Redactor

from .helpers import (
    DOCS_KEY,
    FAKE_KEY,
    PEM,
    POLICY,
    SESSION,
    assistant,
    body,
    read_file,
    tool_result,
    tool_use,
    user,
)

REDACTOR = Redactor(b"t" * 32)


def run(raw: bytes, policy: str = POLICY, memory: Any = None) -> engine.Evaluation:
    return evaluate(policy_from_text(policy), raw, REDACTOR, memory)


def sent(evaluation: engine.Evaluation) -> dict[str, Any]:
    assert evaluation.filtered is not None
    parsed: dict[str, Any] = json.loads(evaluation.filtered)
    return parsed


# ---- actions and precedence ------------------------------------------------------------------


def test_clean_request_is_forwarded_byte_for_byte() -> None:
    raw = b'{"model":"claude-test",  "messages":[{"role":"user","content":"hello"}],"max_tokens":8}'
    evaluation = run(raw)
    assert evaluation.decision == "release"
    assert evaluation.filtered == raw  # not even re-serialised
    assert evaluation.modified is False
    assert evaluation.reinspected and not evaluation.reinspect


def test_log_only_findings_release_unmodified() -> None:
    raw = body(user("write to ops@northwind.example"))
    evaluation = run(raw)
    assert (evaluation.decision, evaluation.action) == ("release", "log")
    assert evaluation.filtered == raw
    assert [f.rule for f in evaluation.findings] == ["email"]


def test_redact_replaces_the_value_and_nothing_else() -> None:
    raw = body(
        user("deploy"), *read_file("toolu_1", "/repo/settings.py", f'KEY = "{FAKE_KEY}"\nDEBUG = True')
    )
    evaluation = run(raw)
    assert evaluation.decision == "release"
    assert evaluation.modified
    assert FAKE_KEY.encode() not in evaluation.filtered  # type: ignore[operator]
    message = sent(evaluation)["messages"]
    placeholder = REDACTOR.placeholder("aws-access-key", FAKE_KEY)
    assert message[2]["content"][0] == {
        "type": "tool_result",
        "tool_use_id": "toolu_1",
        "content": f'KEY = "{placeholder}"\nDEBUG = True',
    }
    # the tool call that produced it is untouched: ids and structure stay intact
    assert message[1] == json.loads(raw)["messages"][1]


def test_finding_has_path_scope_and_masked_value_only() -> None:
    evaluation = run(body(user("x"), *read_file("toolu_1", "/repo/settings.py", f"KEY={FAKE_KEY}")))
    finding = evaluation.findings[0]
    assert (finding.rule, finding.scope, finding.path) == (
        "aws-access-key",
        "tool_result",
        "messages[2].content[0].content",
    )
    assert finding.masked == "AKIA… (20 chars)"
    public = json.dumps([f.public() for f in evaluation.findings] + [h.rows for h in evaluation.hunks])
    assert FAKE_KEY not in public  # what the UI and the audit log get never contains the value


def test_redaction_is_deterministic_so_the_prefix_stays_cacheable() -> None:
    turn_one = body(user("x"), *read_file("toolu_1", "/repo/settings.py", f"KEY={FAKE_KEY}"))
    turn_two = body(
        user("x"),
        *read_file("toolu_1", "/repo/settings.py", f"KEY={FAKE_KEY}"),
        assistant({"type": "text", "text": "I see a key."}),
        user(f"is {FAKE_KEY} the same key?"),
    )
    first, second = sent(run(turn_one)), sent(run(turn_two))
    assert second["messages"][:3] == first["messages"]  # the re-sent prefix is byte-stable
    placeholder = REDACTOR.placeholder("aws-access-key", FAKE_KEY)
    assert second["messages"][4]["content"][0]["text"] == f"is {placeholder} the same key?"
    assert run(turn_one).filtered == run(turn_one).filtered


def test_block_wins_and_produces_no_filtered_request() -> None:
    raw = body(user(f"key {FAKE_KEY} and mail a@b.example"), *read_file("toolu_1", "/repo/id_rsa", PEM))
    evaluation = run(raw)
    assert (evaluation.decision, evaluation.action) == ("block", "block")
    assert evaluation.filtered is None
    assert "private-key" in evaluation.reasons[0]
    assert {f.action for f in evaluation.findings} == {"block", "redact", "log"}


def test_path_rule_blocks_the_content_of_a_matching_file() -> None:
    evaluation = run(body(user("why"), *read_file("toolu_1", "/repo/.env", "DEBUG=1")))
    assert evaluation.decision == "block"
    assert evaluation.findings[0].rule == "env-files"
    assert "/repo/.env" in evaluation.findings[0].note
    # the same content from another file is fine
    assert (
        run(body(user("why"), *read_file("toolu_1", "/repo/settings.ini", "DEBUG=1"))).decision == "release"
    )


def test_approve_holds_and_redactions_are_still_applied() -> None:
    raw = body(user("x"), *read_file("toolu_1", "/repo/dump.txt", f"token {SESSION}\nkey {FAKE_KEY}"))
    evaluation = run(raw)
    assert (evaluation.decision, evaluation.action) == ("approve", "approve")
    assert [f.rule for f in evaluation.pending] == ["session-token"]
    assert FAKE_KEY.encode() not in evaluation.filtered  # type: ignore[operator]
    assert SESSION.encode() in evaluation.filtered  # type: ignore[operator]  # approval decides this one


@pytest.mark.parametrize(
    ("actions", "expected"),
    [
        (["log", "redact"], "redact"),
        (["redact", "approve", "log"], "approve"),
        (["approve", "block", "redact"], "block"),
        ([], "none"),
    ],
)
def test_precedence_block_over_approve_over_redact_over_log(actions: list[str], expected: str) -> None:
    findings = [
        engine.Finding("r", "regex", action, "low", "user_text", "p", 0, 1, "…") for action in actions
    ]
    assert strictest(findings) == expected


def test_allowlisted_matches_are_reported_separately_and_not_touched() -> None:
    raw = body(
        user(f"docs key {DOCS_KEY}"),
        *read_file("toolu_1", "/repo/docs/setup.md", f"example: {FAKE_KEY}"),  # docs/** is allowlisted
    )
    evaluation = run(raw)
    assert evaluation.decision == "release"
    assert evaluation.findings == []
    assert len(evaluation.allowed) == 2
    assert evaluation.filtered == raw


def test_scopes_limit_where_a_rule_looks() -> None:
    policy = """
    rules:
      - id: key
        detector: { type: regex, pattern: 'AKIA[0-9A-Z]{16}' }
        scopes: [tool_result]
        action: block
    """
    assert run(body(user(f"my key is {FAKE_KEY}")), policy).decision == "release"
    assert run(body(user("x"), *read_file("toolu_1", "/a", FAKE_KEY)), policy).decision == "block"


def test_disabled_rules_do_nothing() -> None:
    policy = (
        "rules:\n  - { id: key, detector: { type: regex, pattern: AKIA }, action: block, enabled: false }\n"
    )
    assert run(body(user("AKIA")), policy).decision == "release"


# ---- thinking blocks -------------------------------------------------------------------------


def thinking_request(thought: str) -> bytes:
    return body(
        user("continue"),
        assistant(
            {"type": "thinking", "thinking": thought, "signature": "c2lnbmF0dXJl"},
            {"type": "text", "text": "done"},
        ),
        user("thanks"),
    )


def test_redact_match_inside_thinking_escalates_to_block() -> None:
    raw = thinking_request(f"the file had {FAKE_KEY} in it")
    evaluation = run(raw)
    assert evaluation.decision == "block"
    finding = evaluation.findings[0]
    assert (finding.rule, finding.action, finding.path) == (
        "aws-access-key",
        "block",
        "messages[1].content[0].thinking",
    )
    assert "thinking blocks are signed" in finding.note  # the log explains why redact became block
    assert evaluation.filtered is None


def test_thinking_without_matches_is_passed_through_untouched() -> None:
    raw = thinking_request("nothing interesting here")
    evaluation = run(raw)
    assert evaluation.decision == "release"
    assert evaluation.filtered == raw


def test_thinking_is_never_modified_even_when_other_blocks_are_redacted() -> None:
    raw = body(
        user(f"key {FAKE_KEY}"),
        assistant(
            {"type": "thinking", "thinking": "plan: mail ops@northwind.example", "signature": "c2lnbmF0dXJl"},
            {"type": "redacted_thinking", "data": "b3BhcXVl"},
        ),
    )
    evaluation = run(raw)
    assert evaluation.decision == "release"
    blocks = sent(evaluation)["messages"][1]["content"]
    assert blocks == json.loads(raw)["messages"][1]["content"]


# ---- fail closed -----------------------------------------------------------------------------


@pytest.mark.parametrize("raw", [b"", b"not json", b"[1, 2, 3]", b'"string"', b"\xff\xfe\x00"])
def test_unparseable_bodies_are_blocked(raw: bytes) -> None:
    evaluation = run(raw)
    assert evaluation.decision == "block"
    assert evaluation.filtered is None
    assert "could not be parsed" in evaluation.reasons[0]


def test_detector_exception_blocks_the_request(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "flaky_plugin.py").write_text(
        "def detect(text, context):\n    raise RuntimeError('boom')\n", encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)
    policy = "rules:\n  - { id: flaky, detector: { type: plugin, module: flaky_plugin }, action: log }\n"
    evaluation = run(body(user("perfectly harmless")), policy)
    assert evaluation.decision == "block"  # a `log` rule that crashes still stops the request
    finding = evaluation.findings[0]
    assert (finding.rule, finding.action) == ("flaky", "block")
    assert "RuntimeError" in finding.note


def test_reinspection_blocks_when_a_rule_matches_the_filtered_request() -> None:
    # the second rule does not match the original, only what the redaction produced
    policy = """
    rules:
      - { id: token, detector: { type: regex, pattern: 'tok-[0-9]+' }, action: redact }
      - { id: assignment, detector: { type: regex, pattern: 'value = \\[' }, action: block }
    """
    evaluation = run(body(user("value = tok-12345")), policy)
    assert evaluation.decision == "block"
    assert evaluation.reinspected
    assert [f.rule for f in evaluation.reinspect] == ["assignment"]
    assert evaluation.reinspect[0].stage == "reinspect"
    assert "re-inspection" in evaluation.reasons[0]


def test_reinspection_blocks_when_the_filter_left_a_secret_behind(monkeypatch: pytest.MonkeyPatch) -> None:
    # simulate a bug in the filter: it reports a change but does not remove the match
    monkeypatch.setattr(
        engine,
        "_redact_segment",
        lambda segment, findings, redactor: engine.Hunk(segment.path, segment.scope, []),
    )
    evaluation = run(body(user(f"key {FAKE_KEY}")))
    assert evaluation.decision == "block"
    assert [f.rule for f in evaluation.reinspect] == ["aws-access-key"]


def test_reinspection_failure_blocks(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"n": 0}
    real = engine.inspect

    def second_call_fails(*args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("detector state lost")
        return real(*args, **kwargs)

    monkeypatch.setattr(engine, "inspect", second_call_fails)
    evaluation = run(body(user(f"key {FAKE_KEY}")))
    assert evaluation.decision == "block"
    assert "re-inspection failed" in evaluation.reasons[0]


# ---- approval memory -------------------------------------------------------------------------


class Remembered:
    def __init__(self, outcome: str) -> None:
        self.outcome = outcome

    def recall(self, fingerprint: str) -> str | None:
        return self.outcome


def test_approval_memory_approved_and_denied() -> None:
    raw = body(user("x"), *read_file("toolu_1", "/repo/dump.txt", f"token {SESSION}"))
    approved = run(raw, memory=Remembered("approved"))
    assert approved.decision == "release"
    assert approved.findings[0].remembered == "approved earlier in this session"
    denied = run(raw, memory=Remembered("denied"))
    assert denied.decision == "block"


def test_approval_is_not_needed_for_a_value_a_redaction_removes() -> None:
    policy = """
    rules:
      - { id: key, detector: { type: regex, pattern: 'AKIA[0-9A-Z]{16}' }, action: redact }
      - { id: long-token, detector: { type: regex, pattern: '[A-Z0-9]{20}' }, action: approve }
    """
    evaluation = run(body(user(f"key {FAKE_KEY}")), policy)
    assert evaluation.decision == "release"
    assert FAKE_KEY.encode() not in evaluation.filtered  # type: ignore[operator]


# ---- attachments and responses ---------------------------------------------------------------


def test_attachments_can_only_be_blocked_or_logged() -> None:
    policy = "rules:\n  - { id: big, detector: { type: size, max_attachment_kb: 1 }, action: redact }\n"
    raw = body(
        {
            "role": "user",
            "content": [
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "A" * 8000}}
            ],
        }
    )
    evaluation = run(raw, policy)
    assert evaluation.decision == "block"  # there is nothing to redact in a picture: redact escalates
    assert "cannot be modified" in evaluation.findings[0].note


def test_response_findings_are_reported_and_nothing_else() -> None:
    runtime = policy_from_text(POLICY)
    findings = inspect_response(
        runtime,
        [{"type": "text", "text": f"use {FAKE_KEY}"}, tool_use("toolu_2", "Bash", command="cat .env")],
    )
    assert [(f.rule, f.stage, f.path) for f in findings] == [
        ("aws-access-key", "response", "response.content[0].text")
    ]


def test_tool_result_as_string_list_and_nested_blocks() -> None:
    raw = body(
        assistant(tool_use("toolu_1", "Bash", command="env"), tool_use("toolu_2", "Bash", command="env")),
        {
            "role": "user",
            "content": [
                {"type": "tool_result", "tool_use_id": "toolu_1", "content": f"A={FAKE_KEY}"},
                {
                    "type": "tool_result",
                    "tool_use_id": "toolu_2",
                    "content": [{"type": "text", "text": f"B={FAKE_KEY}"}],
                },
            ],
        },
        tool_result("toolu_3", ""),
    )
    evaluation = run(raw)
    assert [f.path for f in evaluation.findings] == [
        "messages[1].content[0].content",
        "messages[1].content[1].content[0].text",
    ]
    assert FAKE_KEY.encode() not in evaluation.filtered  # type: ignore[operator]
