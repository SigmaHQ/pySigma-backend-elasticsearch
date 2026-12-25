"""Values and field names AND, OR and NOT must not be parsed as query_string operators."""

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


@pytest.mark.parametrize("word", ["AND", "OR", "NOT"])
def test_lucene_operator_word_value_escaped(word):
    assert LuceneBackend().convert(item("fieldA", word)) == [f"fieldA:\\{word}"]


@pytest.mark.parametrize("word", ["AND", "OR", "NOT"])
def test_lucene_operator_word_field_escaped(word):
    assert LuceneBackend().convert(item(word, "x")) == [f"\\{word}:x"]


@pytest.mark.parametrize(
    "value,expected",
    [
        ("and", "fieldA:and"),
        ("ANDROID", "fieldA:ANDROID"),
        ("AND*", "fieldA:AND*"),
        ("AND OR", 'fieldA:"AND OR"'),
    ],
)
def test_lucene_other_values_unchanged(value, expected):
    assert LuceneBackend().convert(item("fieldA", value)) == [expected]


def test_lucene_operator_words_in_list():
    assert LuceneBackend().convert(item("fieldA", ["OR", "NOT", "x"])) == [
        r"fieldA:(\OR OR \NOT OR x)"
    ]


def test_lucene_operator_word_field_exists():
    assert LuceneBackend().convert(item("NOT", None)) == [r"NOT _exists_:\NOT"]


def test_lucene_operator_word_keyword_unchanged():
    assert LuceneBackend().convert(rule("""    keywords:
        - OR
    condition: keywords""")) == ["*OR*"]


def test_elastalert_operator_word_escaped():
    output = yaml.safe_load(ElastalertBackend().convert(item("AND", "OR"))[0])
    assert output["filter"][0]["query"]["query_string"]["query"] == r"\AND:\OR"
