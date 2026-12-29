import re

import pytest

from sigma.backends.elasticsearch import EqlBackend, ESQLBackend, LuceneBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.backends.elasticsearch.lucene_regex import (
    LuceneRegexError,
    escape_for_query,
    to_lucene_regex,
)
from sigma.types import SigmaRegularExpressionFlag

I = {SigmaRegularExpressionFlag.IGNORECASE}


@pytest.mark.parametrize(
    "pattern, flags, expected",
    [
        # match anywhere
        ("ping", set(), ".*(ping).*"),
        # anchors drop the matching .*
        ("^ping", set(), "(ping).*"),
        ("ping$", set(), ".*(ping)"),
        ("^ping$", set(), "(ping)"),
        (r"ping\$", set(), r".*(ping\$).*"),
        # anchors per top-level alternative
        ("^a|b$", set(), "((a).*)|(.*(b))"),
        # a group spanning the whole pattern
        ("(^[a-z]{4}$)|(^[a-z]{8}$)", set(), "(([a-z]{4}))|(([a-z]{8}))"),
        ("(^0oa.*|x)", set(), "((0oa.*))|(.*(x).*)"),
        # a first / last group with anchored alternatives
        (r"(^|\/)\.[^.\/]", set(), r"(()|.*(/))(\.[^./]).*"),
        ("a(b|$)", set(), ".*(a)((b).*|())"),
        # (?:...) and lazy quantifiers
        ("(?:a|b)c", set(), ".*((a|b)c).*"),
        ("a+?b*?c??d{1,2}?", set(), ".*(a+b*c?d{1,2}).*"),
        # empty alternatives
        (r"a(\s|)b", set(), r".*(a(\s|())b).*"),
        # Lucene operators are escaped, other escaped characters unescaped
        ('"#@&<>~', set(), r".*(\"\#\@\&\<\>\~).*"),
        (r"a\/b\'c\.d", set(), r".*(a/b'c\.d).*"),
        # literal braces
        (r"\{\d\}", set(), r".*(\{\d\}).*"),
        ("a{b}", set(), r".*(a\{b\}).*"),
        # unbounded "any character" at the start / end needs no extra .*
        (".{1000,}", set(), "(.{1000,})"),
        # trailing wide '.' bound is the same search as .{n,} and determinizes
        ("Copy-Item .{2,128}", set(), ".*(Copy-Item .{2,})"),
        (".{6,64}", set(), "(.{6,})"),
        ("x.*", set(), ".*(x.*)"),
        (r"a\.*", set(), r".*(a\.*).*"),
        # case-insensitive: flag or (?i) at the start
        ("Ab[c-e]", I, ".*([aA][bB][c-eC-E]).*"),
        ("(?i)Ab", set(), ".*([aA][bB]).*"),
        (r"(?i)\d\S[^x]", set(), r".*(\d\S[^xX]).*"),
        # s flag: Lucene's . already matches line breaks
        ("a.b", {SigmaRegularExpressionFlag.DOTALL}, ".*(a.b).*"),
        ("[A-Fx]", I, ".*([A-Fa-fxX]).*"),
    ],
)
def test_to_lucene_regex(pattern, flags, expected):
    assert to_lucene_regex(pattern, flags) == expected


@pytest.mark.parametrize(
    "pattern, flags",
    [
        (r"\bword\b", set()),
        (r"a\nb", set()),
        (r"\x41", set()),
        (r"(a)\1", set()),
        ("a(?=b)", set()),
        ("a(?!b)", set()),
        ("(?<=a)b", set()),
        ("(?P<name>a)", set()),
        ("a(?i)b", set()),
        ("a^b", set()),
        ("a$b", set()),
        ("a++", set()),
        ("a{,3}", set()),
        ("a", {SigmaRegularExpressionFlag.MULTILINE}),
        ("Copy-Item .{2,128}$", set()),
        ("Copy-Item .{2,128}foo", set()),
        (".{2,128}Copy-Item", set()),
        ("[!-~]", I),
        (r"[!-\~]", set()),
        ("ß", I),
    ],
)
def test_to_lucene_regex_refused(pattern, flags):
    with pytest.raises(LuceneRegexError):
        to_lucene_regex(pattern, flags)


@pytest.mark.parametrize(
    "pattern, flags",
    [
        ("ping", 0),
        ("^C:\\\\Windows", 0),
        ("exe$", 0),
        ("^a|b$", 0),
        (r"(^|/)\.[^./]", 0),
        (r"(?:a|b)+?c", 0),
        (r"a(\s|)b", 0),
        (r"-[a-z]{2,3}\s", re.I),
        (r"\d{2,4}\.x", 0),
        (r"Copy-Item .{2,128}", 0),
    ],
)
def test_to_lucene_regex_same_matches(pattern, flags):
    """Python's re.search on the Sigma regex and a whole-value match of the translation
    (Lucene semantics; the translation is also valid Python regex syntax) agree."""
    values = [
        "",
        "ping",
        "xpingx",
        "PING",
        "C:\\Windows\\x",
        "x C:\\Windows",
        "exe",
        "exe x",
        "a",
        "b",
        "xb",
        "ax",
        ".h",
        "/.h",
        "x/.h",
        "x.h",
        "../",
        "ac",
        "bbc",
        "aac",
        "ab",
        "a b",
        "a  b",
        "-ab ",
        "-ABC x",
        "-a ",
        "12.x",
        "1234.x",
        "1.x",
        "Copy-Item x",
        "Copy-Item xy",
        "Copy-Item " + "x" * 50,
        "Copy-Item " + "x" * 128,
        "Copy-Item " + "x" * 200,
        "pre Copy-Item " + "x" * 50,
    ]
    lucene = re.compile(
        to_lucene_regex(
            pattern, {SigmaRegularExpressionFlag.IGNORECASE} if flags else set()
        ),
        re.S,
    )
    python = re.compile(pattern, flags)
    for value in values:
        assert (python.search(value) is not None) == (
            lucene.fullmatch(value) is not None
        ), value


def test_escape_for_query():
    assert escape_for_query(r"a\"b/c", ['"'], "\\", True) == r"a\\\"b/c"
    assert escape_for_query(r"a\.b/c", ["/"], "\\", False) == r"a\.b\/c"


RULES_ONE_UNTRANSLATABLE = r"""
title: translatable
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        fieldA|re: 'ping'
    condition: sel
---
title: untranslatable
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        fieldA|re: '\bHKTL\b'
    condition: sel
"""


@pytest.mark.parametrize("backend", [LuceneBackend, EqlBackend, ESQLBackend])
def test_untranslatable_regex_is_a_feature_not_supported_error(backend):
    """An untranslatable regex fails only its own rule: it is collected like other
    unsupported features, and the other rules still convert."""
    rules = SigmaCollection.from_yaml(RULES_ONE_UNTRANSLATABLE)
    collecting = backend(collect_errors=True)
    assert len(collecting.convert(rules)) == 1
    assert [rule.title for rule, _ in collecting.errors] == ["untranslatable"]
    assert isinstance(collecting.errors[0][1], SigmaFeatureNotSupportedByBackendError)
    with pytest.raises(SigmaFeatureNotSupportedByBackendError):
        backend().convert(SigmaCollection.from_yaml(RULES_ONE_UNTRANSLATABLE))
