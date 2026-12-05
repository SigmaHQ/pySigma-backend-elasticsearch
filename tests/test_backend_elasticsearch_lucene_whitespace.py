"""Whitespace the query_string parser splits on must stay inside a single Lucene term."""

import json

import pytest
import yaml
from sigma.collection import SigmaCollection

from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.elasticsearch.elasticsearch_elastalert import ElastalertBackend


def rule(detection: str) -> SigmaCollection:
    return SigmaCollection.from_yaml(
        f"""
title: Test
status: test
logsource:
    category: test_category
    product: test_product
detection:
{detection}
"""
    )


def item(field: str, value: str) -> SigmaCollection:
    return rule(
        f"""    sel:
        {field}: {json.dumps(value)}
    condition: sel"""
    )


@pytest.mark.parametrize("ws", ["\t", "\n", "\r", "\u3000"])
def test_lucene_contains_whitespace_escaped(ws):
    value = f"sekurlsa{ws}AND{ws}NOT{ws}host"
    assert LuceneBackend().convert(item("fieldA|contains", value)) == [
        f"fieldA:*sekurlsa\\{ws}AND\\{ws}NOT\\{ws}host*"
    ]


@pytest.mark.parametrize("ws", ["\t", "\n", "\r", "\u3000"])
def test_lucene_plain_value_whitespace_escaped(ws):
    assert LuceneBackend().convert(item("fieldA", f"a{ws}OR{ws}b")) == [
        f"fieldA:a\\{ws}OR\\{ws}b"
    ]


@pytest.mark.parametrize("ws", ["\t", "\n", "\r", "\u3000"])
def test_lucene_keyword_whitespace_escaped(ws):
    assert (
        LuceneBackend().convert(
            rule(
                f"""    keywords:
        - {json.dumps(f"x{ws}OR{ws}y")}
    condition: keywords"""
            )
        )
        == [f"*x\\{ws}OR\\{ws}y*"]
    )


def test_lucene_phrase_keeps_whitespace_literal():
    assert LuceneBackend().convert(item("fieldA", "a b\tc")) == ['fieldA:"a b\tc"']


def test_lucene_space_unchanged():
    assert LuceneBackend().convert(item("fieldA|contains", "a b")) == ["fieldA:*a\\ b*"]


def test_elastalert_contains_tab_escaped():
    output = yaml.safe_load(
        ElastalertBackend().convert(item("fieldA|contains", "a\tOR\tb"))[0]
    )
    assert (
        output["filter"][0]["query"]["query_string"]["query"] == "fieldA:*a\\\tOR\\\tb*"
    )
