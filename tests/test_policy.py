"""Policy loading: schema validation, defaults, allowlists and hot reload that never fails open."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from agentgate.policy import PolicyError, PolicyWatcher, load_policy, policy_from_text

from .helpers import POLICY

ROOT = Path(__file__).resolve().parent.parent


def test_the_shipped_policy_loads() -> None:
    runtime = load_policy(ROOT / "policies" / "default.yaml")
    assert runtime.policy.mode == "enforce"
    assert {rule.type for rule in runtime.rules} == {
        "regex",
        "path",
        "entropy",
        "keywords",
        "builtin",
        "size",
        "plugin",
    }
    assert len(runtime.hash) == 64


def test_defaults() -> None:
    runtime = policy_from_text("rules:\n  - id: r\n    detector: { type: regex, pattern: x }\n")
    policy = runtime.policy
    assert (policy.mode, policy.default_action, policy.store_bodies) == ("enforce", "log", False)
    assert (policy.approval.timeout_seconds, policy.approval.on_timeout) == (120, "block")
    assert runtime.rules[0].action == "log"  # default_action applies to a rule without one
    assert "tool_result" in runtime.rules[0].scopes and "system" in runtime.rules[0].scopes


def test_default_scopes_follow_the_detector_type() -> None:
    runtime = policy_from_text(
        """
        rules:
          - { id: files, detector: { type: path, globs: ['**/.env'] }, action: block }
          - { id: big, detector: { type: size, max_request_kb: 10 }, action: approve }
          - { id: narrow, detector: { type: regex, pattern: x }, scopes: [tool_result], action: redact }
          - { id: wide, detector: { type: regex, pattern: x }, scopes: [all], action: redact }
        """
    )
    scopes = {rule.id: rule.scopes for rule in runtime.rules}
    assert scopes["files"] == frozenset({"tool_result"})
    assert scopes["big"] == frozenset({"request", "image", "document"})
    assert scopes["narrow"] == frozenset({"tool_result"})
    assert {"system", "tools", "user_text", "assistant_text", "tool_use_input", "tool_result"} <= scopes[
        "wide"
    ]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("mode: enforce\nrules: [", "not valid YAML"),
        ("mode: strict\n", "mode"),
        ("unknown_option: 1\n", "unknown_option"),
        ("rules:\n  - id: r\n    detector: { type: regex, pattern: '(' }\n", "r"),
        ("rules:\n  - id: r\n    detector: { type: sonar }\n", "detector"),
        ("rules:\n  - id: r\n    detector: { type: regex, pattern: x }\n    action: delete\n", "action"),
        (
            "rules:\n  - id: r\n    detector: { type: regex, pattern: x }\n    scopes: [everywhere]\n",
            "unknown scope",
        ),
        ("rules:\n  - id: r\n    detector: { type: builtin, name: passport }\n", "unknown builtin"),
        ("rules:\n  - id: r\n    detector: { type: keywords }\n", "keywords"),
        (
            "rules:\n  - { id: r, detector: { type: regex, pattern: x } }\n  - { id: r, detector: { type: regex, pattern: y } }\n",
            "duplicate rule id",
        ),
        ("allowlist:\n  - { rule: nobody, value: x }\n", "unknown rule"),
        ("allowlist:\n  - { rule: all }\n", "exactly one"),
        ("approval: { on_timeout: maybe }\n", "on_timeout"),
        ("- just\n- a list\n", "mapping"),
    ],
)
def test_invalid_policies_are_rejected_with_a_readable_error(text: str, message: str) -> None:
    with pytest.raises(PolicyError) as caught:
        policy_from_text(text)
    assert message in str(caught.value)


def test_missing_keywords_file_is_a_policy_error(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(
        "rules:\n  - id: r\n    detector: { type: keywords, file: nowhere.txt }\n", encoding="utf-8"
    )
    with pytest.raises(PolicyError, match="nowhere.txt"):
        load_policy(path)


def test_allowlist_by_value_and_by_path() -> None:
    runtime = policy_from_text(POLICY)
    assert runtime.allowed("aws-access-key", "AKIAIOSFODNN7EXAMPLE", ())
    assert not runtime.allowed("aws-access-key", "AKIAAGENTGATEFAKE001", ())
    assert not runtime.allowed("email", "AKIAIOSFODNN7EXAMPLE", ())  # the value entry names one rule
    assert runtime.allowed("email", "a@b.example", ("/repo/docs/setup.md",))  # `rule: all` + path_glob
    assert not runtime.allowed("email", "a@b.example", ("/repo/src/app.py",))


def touch(path: Path, text: str, tick: list[int]) -> None:
    """Writes the file with a strictly newer modification time (coarse clocks, fast tests)."""
    path.write_text(text, encoding="utf-8")
    tick[0] += 1
    stamp = 1_800_000_000 + tick[0]
    os.utime(path, (stamp, stamp))


def test_hot_reload_takes_a_valid_change(tmp_path: Path) -> None:
    tick = [0]
    path = tmp_path / "policy.yaml"
    touch(path, POLICY, tick)
    watcher = PolicyWatcher(path)
    before = watcher.runtime.hash
    assert watcher.poll() is None  # nothing changed
    touch(path, POLICY.replace("mode: enforce", "mode: monitor"), tick)
    assert watcher.poll() == "reloaded"
    assert watcher.runtime.policy.mode == "monitor"
    assert watcher.runtime.hash != before


def test_hot_reload_keeps_the_old_policy_when_the_new_one_is_invalid(tmp_path: Path) -> None:
    tick = [0]
    path = tmp_path / "policy.yaml"
    touch(path, POLICY, tick)
    watcher = PolicyWatcher(path)
    active = watcher.runtime
    # a typo that would switch enforcement off if it were accepted
    touch(path, POLICY.replace("action: block", "action: blok"), tick)
    assert watcher.poll() == "error"
    assert watcher.runtime is active  # never fail open: the last valid policy stays in force
    assert "action" in watcher.last_error
    assert watcher.poll() is None  # the same broken file is not reported twice
    # an empty or half-written file is just as invalid
    touch(path, "rules: [", tick)
    assert watcher.poll() == "error"
    assert watcher.runtime is active
    # fixing the file brings the new policy in and clears the error
    touch(path, POLICY.replace("timeout_seconds: 10", "timeout_seconds: 30"), tick)
    assert watcher.poll() == "reloaded"
    assert watcher.last_error == ""
    assert watcher.runtime.policy.approval.timeout_seconds == 30


def test_hot_reload_watches_keyword_files(tmp_path: Path) -> None:
    tick = [0]
    words = tmp_path / "customers.txt"
    touch(words, "Northwind\n", tick)
    path = tmp_path / "policy.yaml"
    touch(
        path,
        "rules:\n  - { id: c, detector: { type: keywords, file: customers.txt }, action: redact }\n",
        tick,
    )
    watcher = PolicyWatcher(path)
    touch(words, "Northwind\nFabrikam\n", tick)
    assert watcher.poll() == "reloaded"
    touch(words, "", tick)  # an emptied list would silently disable the rule
    assert watcher.poll() == "error"


def test_an_invalid_policy_at_start_is_fatal(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text("mode: nonsense\n", encoding="utf-8")
    with pytest.raises(PolicyError):
        PolicyWatcher(path)
    with pytest.raises(PolicyError):
        PolicyWatcher(tmp_path / "missing.yaml")
