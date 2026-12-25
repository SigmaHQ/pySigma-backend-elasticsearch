"""The regex translation takes time proportional to the length of the pattern."""

import sys
import time

import pytest

from sigma.backends.elasticsearch import lucene_regex
from sigma.backends.elasticsearch.lucene_regex import LuceneRegexError, to_lucene_regex
from sigma.types import SigmaRegularExpressionFlag

I = {SigmaRegularExpressionFlag.IGNORECASE}


def timed(pattern, flags=set()):
    # Warm-up: the one-time letter table is not part of the measured cost.
    to_lucene_regex("[!-/]", I)
    start = time.perf_counter()
    result = to_lucene_regex(pattern, flags)
    return result, time.perf_counter() - start


def budget(length):
    """Allowed time: generous compared to translating a plain pattern of the same length,
    so the check does not depend on the speed of the machine or on coverage tracing.
    Quadratic work or a walk over every code point of a range takes far longer."""
    _, baseline = timed("a" * length)
    return 0.5 + 20 * baseline


def test_case_insensitive_ranges_without_letters():
    rng = "\U00040000-\U0010ffff"
    pattern = "(?i)[" + rng * 64 + "]"
    result, elapsed = timed(pattern)
    assert result == ".*([" + rng * 64 + "]).*"
    assert elapsed < budget(len(pattern))


def test_case_insensitive_punctuation_range_with_letters_still_rejected():
    with pytest.raises(LuceneRegexError, match="range !-~"):
        to_lucene_regex("[!-~]", I)


@pytest.mark.parametrize(
    "low,high",
    [
        (0x21, 0x2F),
        (0x21, 0x41),
        (0x5B, 0x60),
        (0x5B, 0x61),
        (0x7B, 0xBF),
        (0x2000, 0x206F),
        (0x1F600, 0x1F64F),
        (0xE000, 0xF8FF),
        (0x40000, 0x10FFFF),
        (0x2FA1D, 0x2FA1E),
        (0x10FFFF, 0x10FFFF),
    ],
)
def test_contains_letter_matches_full_scan(low, high):
    expected = any(chr(cp).isalpha() for cp in range(low, high + 1))
    assert lucene_regex._contains_letter(low, high) == expected


def test_letter_intervals_cover_every_letter():
    starts, ends = lucene_regex._letter_intervals()
    letters = sum(e - s + 1 for s, e in zip(starts, ends))
    assert letters == sum(1 for cp in range(sys.maxunicode + 1) if chr(cp).isalpha())


def test_many_empty_groups_at_the_end():
    n = 4000
    pattern = "x(" + "()" * n + ")"
    result, elapsed = timed(pattern)
    assert result == ".*(x(" + "()" * n + ")).*"
    assert elapsed < budget(len(pattern))


def test_many_literal_braces():
    n = 32000
    pattern = "a" + "{," * n + "x}"
    result, elapsed = timed(pattern)
    assert result == ".*(a" + "\\{," * n + "x\\}).*"
    assert elapsed < budget(len(pattern))


@pytest.mark.parametrize(
    "pattern,expected",
    [
        ("a{2}", ".*(a{2}).*"),
        ("a{2,}", ".*(a{2,}).*"),
        ("a{2,3}?", ".*(a{2,3}).*"),
        ("a{x}", ".*(a\\{x\\}).*"),
        ("a{2,x}", ".*(a\\{2,x\\}).*"),
        ("a{1,2,3}", ".*(a\\{1,2,3\\}).*"),
        ("a{", ".*(a\\{).*"),
        ("a{2 }", ".*(a\\{2 \\}).*"),
    ],
)
def test_quantifier_braces(pattern, expected):
    assert to_lucene_regex(pattern) == expected


def test_quantifier_without_lower_bound_rejected():
    with pytest.raises(LuceneRegexError, match="Quantifier"):
        to_lucene_regex("a{,3}")


@pytest.mark.parametrize(
    "pattern,expected",
    [
        ("a(b|$)", ".*(a)((b).*|())"),
        ("[(]a(b|$)", ".*([(]a)((b).*|())"),
        (r"\(a(b|$)", r".*(\(a)((b).*|())"),
        ("(a)(b|$)", ".*((a))((b).*|())"),
    ],
)
def test_group_at_the_end(pattern, expected):
    assert to_lucene_regex(pattern) == expected
