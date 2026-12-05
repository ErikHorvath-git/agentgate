"""Every detector type, including the checksum validators."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from agentgate.detectors import (
    BuiltinDetector,
    DetectorError,
    EntropyDetector,
    KeywordsDetector,
    PathDetector,
    PluginDetector,
    RegexDetector,
    SizeDetector,
    iban_ok,
    load_keywords,
    luhn_ok,
    rodne_cislo_ok,
    shannon_entropy,
)
from agentgate.globs import glob_match
from agentgate.messages import Segment

from .helpers import FAKE_KEY, seg


def found(detector: object, text: str, **extra: object) -> list[str]:
    segment = seg(text, **extra)  # type: ignore[arg-type]
    return [text[span.start : span.end] for span in detector.find(segment)]  # type: ignore[attr-defined]


# ---- regex ---------------------------------------------------------------------------------


def test_regex_finds_every_match_with_its_position() -> None:
    detector = RegexDetector(r"\bAKIA[0-9A-Z]{16}\b")
    text = f"a={FAKE_KEY}\nb={FAKE_KEY}"
    spans = detector.find(seg(text))
    assert [(s.start, s.end) for s in spans] == [(2, 22), (25, 45)]


def test_regex_group_narrows_the_match_to_the_secret() -> None:
    detector = RegexDetector(r"password\s*=\s*(\S+)", group=1)
    assert found(detector, "password = hunter2-not-real") == ["hunter2-not-real"]


def test_regex_flags_and_empty_matches() -> None:
    assert found(RegexDetector("secret", ignore_case=True), "SeCrEt") == ["SeCrEt"]
    assert found(RegexDetector("x*"), "abc") == []  # empty matches are not findings


def test_regex_that_does_not_compile_is_a_detector_error() -> None:
    with pytest.raises(DetectorError):
        RegexDetector("(unclosed")


# ---- keywords ------------------------------------------------------------------------------


def test_keywords_case_and_whole_word() -> None:
    words = ["Northwind Traders", "ACME"]
    assert found(KeywordsDetector(words), "ship to northwind traders") == []
    assert found(KeywordsDetector(words, case_insensitive=True), "ship to northwind traders") == [
        "northwind traders"
    ]
    assert found(KeywordsDetector(words), "ACMEX and ACME") == ["ACME", "ACME"]
    assert found(KeywordsDetector(words, whole_word=True), "ACMEX and ACME") == ["ACME"]


def test_keywords_file_skips_comments_and_blank_lines(tmp_path: Path) -> None:
    path = tmp_path / "words.txt"
    path.write_text("# customers\n\nNorthwind\n  Fabrikam  \n", encoding="utf-8")
    assert load_keywords(path) == ["Northwind", "Fabrikam"]


def test_keywords_longest_match_wins() -> None:
    detector = KeywordsDetector(["Kowalski", "Kowalski Logistics"])
    assert found(detector, "invoice for Kowalski Logistics") == ["Kowalski Logistics"]


# ---- entropy -------------------------------------------------------------------------------


def test_shannon_entropy() -> None:
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2
    assert shannon_entropy("") == 0


def test_entropy_flags_random_tokens_not_words_or_paths() -> None:
    detector = EntropyDetector(min_length=24, min_entropy=4.2)
    sample = "Zk9QaVJ3TXl4VDdCc2c0ZEhMbm8yVWVKcTVhWXRDMXY"  # random characters, not a credential
    assert found(detector, f"session={sample}\nstatus=ok") == [sample]
    assert found(detector, "internationalisation_of_the_configuration_module") == []
    assert found(detector, "/usr/lib/python3/site-packages/agentgate/detectors/structural") == []
    assert found(detector, "a" * 64) == []


def test_entropy_hex_charset() -> None:
    detector = EntropyDetector(min_length=32, min_entropy=3.0, charset="hex", require_mixed=False)
    digest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    assert found(detector, f"sha256: {digest}") == [digest]


# ---- builtin validators ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("number", "valid"),
    [
        ("4111 1111 1111 1111", True),  # the well-known Visa test number
        ("5555-5555-5555-4444", True),
        ("4111 1111 1111 1112", False),
        ("1234 5678 9012 3456", False),
    ],
)
def test_luhn(number: str, valid: bool) -> None:
    assert luhn_ok(number.replace(" ", "").replace("-", "")) is valid


@pytest.mark.parametrize(
    ("iban", "valid"),
    [
        ("SK3112000000198742637541", True),
        ("SK31 1200 0000 1987 4263 7541", True),
        ("DE89370400440532013000", True),
        ("GB82WEST12345698765432", True),
        ("SK3112000000198742637542", False),  # one digit off: mod-97 fails
        ("SK311200000019874263754", False),  # wrong length for SK
        ("XX3112000000198742637541", False),  # unknown country
    ],
)
def test_iban_checksum(iban: str, valid: bool) -> None:
    assert iban_ok(iban) is valid


@pytest.mark.parametrize(
    ("number", "valid"),
    [
        ("736028/5163", True),  # woman born 1973-10-28, divisible by 11
        ("7360285163", True),
        ("736028/5164", False),  # mod 11 fails
        ("731328/5163", False),  # month 13
        ("900101/1235", False),
        ("480101/123", True),  # before 1954: nine digits, no check digit
        ("600101/123", False),  # nine digits are only valid before 1954
    ],
)
def test_rodne_cislo(number: str, valid: bool) -> None:
    assert rodne_cislo_ok(number) is valid


def test_builtin_detectors_only_report_validated_matches() -> None:
    assert found(BuiltinDetector("credit_card"), "card 4111 1111 1111 1111, order 1234 5678 9012 3456") == [
        "4111 1111 1111 1111"
    ]
    assert found(BuiltinDetector("iban"), "pay SK3112000000198742637541 not SK3112000000198742637542") == [
        "SK3112000000198742637541"
    ]
    assert found(BuiltinDetector("sk_rodne_cislo"), "rč 736028/5163, tel. 736028/5164") == ["736028/5163"]
    assert found(BuiltinDetector("email"), "mail jana.novakova@northwind.example now") == [
        "jana.novakova@northwind.example"
    ]
    assert found(BuiltinDetector("phone"), "call +421 905 123 456 today") == ["+421 905 123 456"]
    assert found(BuiltinDetector("phone"), "version 1.2.3 build 20261205") == []


def test_unknown_builtin_is_a_detector_error() -> None:
    with pytest.raises(DetectorError):
        BuiltinDetector("passport")


# ---- path ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("glob", "path", "expected"),
    [
        ("**/.env", "/work/repo/.env", True),
        ("**/.env", ".env", True),
        ("**/.env", "/work/repo/.envrc", False),
        ("**/.env.*", "/work/repo/.env.production", True),
        ("**/secrets/**", "/work/repo/secrets/db/password.txt", True),
        ("**/secrets/**", "/work/repo/src/secrets.py", False),
        ("docs/**", "/work/repo/docs/setup.md", True),
        ("docs/**", "/work/repo/src/docs.py", False),
        ("*.pem", "/work/repo/config/deploy_key.pem", True),
    ],
)
def test_glob_matching(glob: str, path: str, expected: bool) -> None:
    assert glob_match(glob, path) is expected


def test_path_detector_covers_the_whole_result_of_a_matching_file() -> None:
    detector = PathDetector(["**/.env"])
    content = "A=1\nB=2"
    spans = detector.find(seg(content, files=("/work/repo/.env",)))
    assert [(s.start, s.end) for s in spans] == [(0, len(content))]
    assert detector.find(seg(content, files=("/work/repo/README.md",))) == []
    # in the tool call itself only the path is the match
    call = Segment("p", "tool_use_input", "cat /work/repo/.env", files=("/work/repo/.env",))
    assert [(s.start, s.end) for s in detector.find(call)] == [(4, 19)]


# ---- size ----------------------------------------------------------------------------------


def test_size_detector_request_and_attachment_limits() -> None:
    detector = SizeDetector(max_request_kb=1, max_attachment_kb=2)
    request = Segment("$", "request", "request_bytes=2048", mutable=False, kind="meta", meta={"bytes": 2048})
    assert len(detector.find(request)) == 1
    small = Segment("$", "request", "request_bytes=512", mutable=False, kind="meta", meta={"bytes": 512})
    assert detector.find(small) == []
    image = Segment("m[0]", "image", "media_type=image/png", mutable=False, kind="meta", meta={"bytes": 4096})
    assert len(detector.find(image)) == 1
    with pytest.raises(DetectorError):
        SizeDetector()


# ---- plugin --------------------------------------------------------------------------------


def test_plugin_detector_calls_a_user_function(tmp_path: Path) -> None:
    (tmp_path / "my_rules.py").write_text(
        textwrap.dedent(
            """
            def detect(text, context):
                at = text.find("TICKET-")
                return [] if at < 0 else [(at, at + 11, "ticket in " + context["scope"])]

            def broken(text, context):
                raise RuntimeError("boom")

            def nonsense(text, context):
                return [(5, 2)]
            """
        ),
        encoding="utf-8",
    )
    detector = PluginDetector("my_rules", search=(tmp_path,))
    spans = detector.find(seg("see TICKET-1234 please"))
    assert [(s.start, s.end, s.note) for s in spans] == [(4, 15, "ticket in tool_result")]
    # a plugin that raises or returns nonsense raises here, never "no findings":
    # the engine turns any detector exception into a block (test_engine.py)
    with pytest.raises(RuntimeError):
        PluginDetector("my_rules", "broken", search=(tmp_path,)).find(seg("x"))
    with pytest.raises(ValueError, match="outside the text"):
        PluginDetector("my_rules", "nonsense", search=(tmp_path,)).find(seg("0123456789"))
    with pytest.raises(DetectorError):
        PluginDetector("no_such_module_anywhere", search=(tmp_path,))
