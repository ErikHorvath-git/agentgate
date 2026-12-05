"""Built-in detectors with checksum validation: a match is a candidate that also validates."""

from __future__ import annotations

import re
from collections.abc import Callable

from ..messages import Segment
from .base import DetectorError, Span


def luhn_ok(digits: str) -> bool:
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, char in enumerate(reversed(digits)):
        n = int(char)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0 and len(set(digits)) > 1


# length of the IBAN per country (ISO 13616), the countries a European project meets
_IBAN_LENGTH = {
    "AD": 24,
    "AT": 20,
    "BE": 16,
    "BG": 22,
    "CH": 21,
    "CY": 28,
    "CZ": 24,
    "DE": 22,
    "DK": 18,
    "EE": 20,
    "ES": 24,
    "FI": 18,
    "FR": 27,
    "GB": 22,
    "GR": 27,
    "HR": 21,
    "HU": 28,
    "IE": 22,
    "IS": 26,
    "IT": 27,
    "LI": 21,
    "LT": 20,
    "LU": 20,
    "LV": 21,
    "MC": 27,
    "MT": 31,
    "NL": 18,
    "NO": 15,
    "PL": 28,
    "PT": 25,
    "RO": 24,
    "SE": 24,
    "SI": 19,
    "SK": 24,
    "SM": 27,
}


def iban_ok(candidate: str) -> bool:
    iban = re.sub(r"\s+", "", candidate).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", iban):
        return False
    expected = _IBAN_LENGTH.get(iban[:2])
    if expected is not None and len(iban) != expected:
        return False
    rearranged = iban[4:] + iban[:4]
    return int("".join(str(int(char, 36)) for char in rearranged)) % 97 == 1


def rodne_cislo_ok(candidate: str) -> bool:
    """Slovak/Czech birth number: YYMMDD/XXX(X). Month +50 for women, +20/+70 for the extra
    series since 2004. Ten-digit numbers must be divisible by 11 (the historical exception:
    remainder 10 written as check digit 0). Nine-digit numbers were issued until 1953 and have
    no check digit, so they are accepted only when written with the slash."""
    match = re.fullmatch(r"(\d{2})(\d{2})(\d{2})(/?)(\d{3,4})", candidate.strip())
    if not match:
        return False
    year, month, day, slash, tail = match.groups()
    month_n, day_n = int(month), int(day)
    if month_n > 70:
        month_n -= 70
    elif month_n > 50:
        month_n -= 50
    elif month_n > 20:
        month_n -= 20
    if not 1 <= month_n <= 12 or not 1 <= day_n <= 31:
        return False
    if day_n > (29 if month_n == 2 else 30 if month_n in (4, 6, 9, 11) else 31):
        return False
    if len(tail) == 3:
        return bool(slash) and int(year) <= 53 and tail != "000"
    number = year + month + day + tail
    if int(number) % 11 == 0:
        return True
    return int(number[:9]) % 11 == 10 and number[9] == "0"


_EMAIL = re.compile(
    r"(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}(?![\w-])"
)
_IBAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{2,4}){3,8}(?![A-Za-z0-9])")
_CARD = re.compile(r"(?<![\d.])(?:\d[ -]?){12,18}\d(?![\d.])")
_RODNE = re.compile(r"(?<![\d/])\d{6}/?\d{3,4}(?![\d/])")
_PHONE = re.compile(
    r"(?<![\w+])(?:\+|00)[1-9]\d{0,2}(?:[ ./-]?\(?\d{1,4}\)?){2,5}(?![\w])|(?<![\w+])0[1-9]\d{2}[ ]?\d{3}[ ]?\d{3}(?!\w)"
)


def _phone_ok(candidate: str) -> bool:
    digits = re.sub(r"\D", "", candidate)
    return 9 <= len(digits) <= 15


BUILTINS: dict[str, tuple[re.Pattern[str], Callable[[str], bool] | None]] = {
    "email": (_EMAIL, None),
    "iban": (_IBAN, iban_ok),
    "credit_card": (_CARD, lambda text: luhn_ok(re.sub(r"[ -]", "", text))),
    "sk_rodne_cislo": (_RODNE, rodne_cislo_ok),
    "phone": (_PHONE, _phone_ok),
}


class BuiltinDetector:
    kinds: tuple[str, ...] = ("text", "thinking")

    def __init__(self, name: str) -> None:
        if name not in BUILTINS:
            raise DetectorError(f"unknown builtin detector {name!r} (known: {', '.join(sorted(BUILTINS))})")
        self.name = name
        self.pattern, self.validate = BUILTINS[name]

    def find(self, segment: Segment) -> list[Span]:
        spans = []
        for match in self.pattern.finditer(segment.text):
            if self.validate is None or self.validate(match.group(0)):
                spans.append(Span(match.start(), match.end(), self.name))
        return spans
