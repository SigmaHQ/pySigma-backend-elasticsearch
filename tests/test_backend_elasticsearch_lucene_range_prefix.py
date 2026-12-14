"""Plain values with a leading < or > must not become query_string range queries."""

import json

import pytest
import yaml
from sigma.collection import SigmaCollection

from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.elasticsearch.elasticsearch_elastalert import ElastalertBackend


def rule(detection: str) -> SigmaCollection:
    return SigmaCollection.from_yaml(f"""
title: Test
status: test
logsource:
    category: test_category
    product: test_product
detection:
{detection}
""")


def item(field: str, value) -> SigmaCollection:
    return rule(f"""    sel:
        {field}: {json.dumps(value)}
    condition: sel""")


@pytest.mark.parametrize(
    "value,expected",
    [
        ("<5", r'fieldA:"\<5"'),
        (">5", r'fieldA:"\>5"'),
        (">=3", r'fieldA:"\>\=3"'),
        ("<=abc", r'fieldA:"\<\=abc"'),
        ("<", r'fieldA:"\<"'),
        ("<a b>", r'fieldA:"\<a b\>"'),
    ],
)
def test_lucene_leading_angle_bracket_phrase_quoted(value, expected):
    assert LuceneBackend().convert(item("fieldA", value)) == [expected]


def test_lucene_inner_angle_bracket_not_quoted():
    assert LuceneBackend().convert(item("fieldA", "a<5")) == [r"fieldA:a\<5"]


def test_lucene_leading_angle_bracket_with_wildcard_unchanged():
    # A wildcard turns the term into a wildcard query, which is not parsed as a range.
    assert LuceneBackend().convert(item("fieldA|startswith", "<5")) == [r"fieldA:\<5*"]


def test_lucene_leading_angle_bracket_in_list_phrase_quoted():
    assert LuceneBackend().convert(item("fieldA", ["<5", "x"])) == [
        r'fieldA:("\<5" OR x)'
    ]


def test_lucene_leading_angle_bracket_keyword_unchanged():
    assert LuceneBackend().convert(rule("""    keywords:
        - '<5'
    condition: keywords""")) == [r"*\<5*"]


def test_elastalert_leading_angle_bracket_phrase_quoted():
    output = yaml.safe_load(ElastalertBackend().convert(item("fieldA", "<5"))[0])
    assert output["filter"][0]["query"]["query_string"]["query"] == r'fieldA:"\<5"'
