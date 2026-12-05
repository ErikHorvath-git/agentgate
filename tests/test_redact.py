"""Deterministic placeholders and masking."""

from __future__ import annotations

import re

import pytest

from agentgate.redact import PLACEHOLDER, Redactor, mask, placeholder_spans

KEY = b"k" * 32


def test_placeholder_is_deterministic_for_one_key() -> None:
    first, second = Redactor(KEY), Redactor(KEY)
    assert first.placeholder("aws_key", "AKIAAGENTGATEFAKE001") == second.placeholder(
        "aws_key", "AKIAAGENTGATEFAKE001"
    )
    assert re.fullmatch(
        r"\[REDACTED:aws_key:[0-9a-f]{8}\]", first.placeholder("aws_key", "AKIAAGENTGATEFAKE001")
    )


def test_placeholder_depends_on_value_label_and_key() -> None:
    redactor = Redactor(KEY)
    base = redactor.placeholder("aws_key", "value-one")
    assert redactor.placeholder("aws_key", "value-two") != base  # different secrets stay distinguishable
    assert redactor.placeholder("other", "value-one") != base
    assert Redactor(b"x" * 32).placeholder("aws_key", "value-one") != base  # no key, no way back to the value


def test_key_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AG_TEST_KEY", "operator secret")
    first, second = Redactor.from_env("AG_TEST_KEY"), Redactor.from_env("AG_TEST_KEY")
    assert not first.ephemeral
    assert first.placeholder("r", "v") == second.placeholder("r", "v")
    monkeypatch.delenv("AG_TEST_KEY")
    random_one, random_two = Redactor.from_env("AG_TEST_KEY"), Redactor.from_env("AG_TEST_KEY")
    assert random_one.ephemeral
    assert random_one.placeholder("r", "v") != random_two.placeholder("r", "v")


def test_short_keys_are_refused() -> None:
    with pytest.raises(ValueError, match="16 bytes"):
        Redactor(b"short")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("AKIAAGENTGATEFAKE001", "AKIA… (20 chars)"),
        ("hunter2", "hu… (7 chars)"),  # a short value shows less than four characters
        ("ab", "… (2 chars)"),
        ("line\nbreak-and-more", "line… (19 chars)"),
    ],
)
def test_mask_shows_at_most_four_characters(value: str, expected: str) -> None:
    assert mask(value) == expected


def test_placeholders_are_recognised_in_text() -> None:
    text = f"a {Redactor(KEY).placeholder('rule-1', 'v')} b"
    assert placeholder_spans(text) == [(2, len(text) - 2)]
    assert placeholder_spans("nothing here") == []
    assert PLACEHOLDER.fullmatch("[REDACTED:pii.iban:0123abcd]")
