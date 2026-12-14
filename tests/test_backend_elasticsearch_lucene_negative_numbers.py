"""Negative numbers must not be parsed as the query_string NOT operator."""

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


@pytest.mark.parametrize(
    "value,expected",
    [
        ("-5", r"fieldA:\-5"),
        ("-5.5", r"fieldA:\-5.5"),
        ("5", "fieldA:5"),
        ("0", "fieldA:0"),
    ],
)
def test_lucene_number(value, expected):
    assert LuceneBackend().convert(rule(f"""    sel:
        fieldA: {value}
    condition: sel""")) == [expected]


def test_lucene_negative_number_string_still_escaped():
    assert LuceneBackend().convert(rule("""    sel:
        fieldA: '-5'
    condition: sel""")) == [r"fieldA:\-5"]


def test_lucene_negative_numbers_in_list():
    assert LuceneBackend().convert(rule("""    sel:
        fieldA:
            - -1
            - 2
            - '-3'
    condition: sel""")) == [r"fieldA:(\-1 OR 2 OR \-3)"]


def test_lucene_negative_number_keyword():
    assert LuceneBackend().convert(rule("""    keywords:
        - -7
        - 8
    condition: keywords""")) == [r"\-7 OR 8"]


def test_lucene_negative_number_negated():
    assert LuceneBackend().convert(rule("""    sel:
        fieldA: -5
    condition: not sel""")) == [r"NOT fieldA:\-5"]


def test_lucene_negative_number_compare_unchanged():
    # Range syntax accepts a leading minus sign.
    assert LuceneBackend().convert(rule("""    sel:
        fieldA|gt: -5
    condition: sel""")) == ["fieldA:>-5"]


def test_elastalert_negative_number():
    output = yaml.safe_load(ElastalertBackend().convert(rule("""    sel:
        fieldA: -5
    condition: sel"""))[0])
    assert output["filter"][0]["query"]["query_string"]["query"] == r"fieldA:\-5"
