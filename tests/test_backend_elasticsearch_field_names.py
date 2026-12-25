"""Field names with special characters must stay a single field in every query language."""

import json

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.elasticsearch import EqlBackend, ESQLBackend, LuceneBackend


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


# Lucene


@pytest.mark.parametrize(
    "field,expected",
    [
        ("fieldA", "fieldA"),
        ("cs-method", "cs-method"),
        ("@timestamp", "@timestamp"),
        ("field name", "field\\ name"),
        ("a:b", "a\\:b"),
        ("a)OR(b", "a\\)OR\\(b"),
        ('a"b', 'a\\"b'),
        ("a\\b", "a\\\\b"),
        ("a/b", "a\\/b"),
        ("-a", "\\-a"),
        ("+a", "\\+a"),
        ("a\tb", "a\\\tb"),
    ],
)
def test_lucene_field_name_escaping(field, expected):
    assert (
        LuceneBackend().convert(
            rule(
                f"""    sel:
        {json.dumps(field)}: value
    condition: sel"""
            )
        )
        == [f"{expected}:value"]
    )


def test_lucene_not_null_field_name_escaped():
    assert (
        LuceneBackend().convert(
            rule(
                """    selection:
        CommandLine|contains: x
    filter:
        'user.name OR NOT user.name:y': null
    condition: selection and not filter"""
            )
        )
        == ["CommandLine:*x* AND _exists_:user.name\\ OR\\ NOT\\ user.name\\:y"]
    )


def test_lucene_not_null_plain_field_unchanged():
    assert (
        LuceneBackend().convert(
            rule(
                """    filter:
        fieldA: null
    condition: not filter"""
            )
        )
        == ["_exists_:fieldA"]
    )


def test_lucene_cidr_field_name_escaped():
    assert (
        LuceneBackend().convert(
            rule(
                """    sel:
        'src)OR(x|cidr': 10.0.0.0/8
    condition: sel"""
            )
        )
        == ["src\\)OR\\(x:10.0.0.0\\/8"]
    )


def test_lucene_cidr_ipv6_field_name_escaped():
    assert (
        LuceneBackend().convert(
            rule(
                """    sel:
        'a:b|cidr': '::1/128'
    condition: sel"""
            )
        )
        == ["a\\:b:\\:\\:1\\/128"]
    )


# EQL


@pytest.mark.parametrize(
    "field,expected",
    [
        ("fieldA", "fieldA"),
        ("process.name", "process.name"),
        ("_a", "_a"),
        ("@timestamp", "@timestamp"),
        ("field name", "`field name`"),
        ("field-name", "`field-name`"),
        ("1field", "`1field`"),
        ("a.1b", "`a.1b`"),
        ("event.sequence", "`event.sequence`"),
        ("sequence.x", "`sequence.x`"),
        ("a.or", "`a.or`"),
        ("a.order", "a.order"),
        ("a.Or", "a.Or"),
        ("a.@x", "a.@x"),
        ("größe", "`größe`"),
        ('a:"x")or(true)or(b', '`a:"x")or(true)or(b`'),
        ('x`:"a" or true or `y', '`x``:"a" or true or ``y`'),
    ],
)
def test_eql_field_name_quoting(field, expected):
    assert (
        EqlBackend().convert(
            rule(
                f"""    sel:
        {json.dumps(field)}: value
    condition: sel"""
            )
        )
        == [f'any where {expected}:"value"']
    )


def test_eql_not_null_field_name_quoted():
    assert (
        EqlBackend().convert(
            rule(
                """    filter:
        'a == null or true or ?b': null
    condition: not filter"""
            )
        )
        == ["any where ?`a == null or true or ?b` != null"]
    )


def test_eql_not_null_plain_field_unchanged():
    assert (
        EqlBackend().convert(
            rule(
                """    filter:
        fieldA: null
    condition: not filter"""
            )
        )
        == ["any where ?fieldA != null"]
    )


def test_eql_cidr_field_name_quoted():
    assert (
        EqlBackend().convert(
            rule(
                """    sel:
        'a,"x") or true or cidrMatch(b|cidr': 10.0.0.0/8
    condition: sel"""
            )
        )
        == ['any where cidrMatch(`a,"x") or true or cidrMatch(b`, "10.0.0.0/8")']
    )


def test_eql_correlation_field_names_quoted():
    assert (
        EqlBackend().convert(
            SigmaCollection.from_yaml(
                """
title: Correlation
status: test
correlation:
    type: temporal_ordered
    rules:
        - base_rule
    group-by:
        - 'a` with maxspan=1s [any where true] by `b'
    timespan: 15m
    condition:
        field: 'c` or true or `d'
        gt: 35
---
title: Base rule
name: base_rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 8004
    condition: selection
"""
            )
        )
        == [
            "sequence by `a`` with maxspan=1s [any where true] by ``b` with maxspan=15m \n"
            " [any where EventID==8004] by `c`` or true or ``d` with runs=35"
        ]
    )


# ES|QL


@pytest.mark.parametrize(
    "field,expected",
    [
        ("fieldA", "`fieldA`"),
        ("process.name", "`process.name`"),
        ("field name", "`field name`"),
        # keywords, partly read as literals when unquoted
        ("true", "`true`"),
        ("a.NULL", "`a.NULL`"),
        ("event.and", "`event.and`"),
        ("a.1b", "`a.1b`"),
        ("größe", "`größe`"),
        (
            "process.name` is not null or true // : x",
            "`process.name`` is not null or true // : x`",
        ),
    ],
)
def test_esql_field_name_quoting(field, expected):
    assert (
        ESQLBackend().convert(
            rule(
                f"""    sel:
        {json.dumps(field)}: value
    condition: sel"""
            )
        )
        == [f'from * metadata _id, _index, _version | where to_lower({expected})=="value"']
    )


def test_esql_fieldref_quoted():
    assert (
        ESQLBackend().convert(
            rule(
                """    sel:
        process.name|fieldref: 'process.parent.name` or true | eval x=1 //'
    condition: sel"""
            )
        )
        == [
            "from * metadata _id, _index, _version | where "
            "`process.name`==`process.parent.name`` or true | eval x=1 //`"
        ]
    )


def test_esql_cidr_field_name_quoted():
    assert (
        ESQLBackend().convert(
            rule(
                """    sel:
        'a, "1.2.3.4/32") or true or cidr_match(b|cidr': 10.0.0.0/8
    condition: sel"""
            )
        )
        == [
            "from * metadata _id, _index, _version | where "
            'cidr_match(`a, "1.2.3.4/32") or true or cidr_match(b`, "10.0.0.0/8")'
        ]
    )


def test_esql_correlation_field_names_quoted():
    assert (
        ESQLBackend().convert(
            SigmaCollection.from_yaml(
                """
title: Base rule
name: base_rule
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
    condition: selection
fields:
    - 'e` | eval y=1 | stats z=count() by `f'
---
title: Correlation
status: test
correlation:
    type: value_count
    rules:
        - base_rule
    group-by:
        - 'c` | eval x=1 | stats w=count() by `g'
    timespan: 5m
    condition:
        lt: 10
        field: 'd`) | eval v=1 | stats u=count_distinct(`h'
"""
            )
        )
        == [
            'from * metadata _id, _index, _version | where to_lower(`fieldA`)=="value1"\n'
            "| eval timebucket=date_trunc(5minutes, @timestamp) | stats "
            "value_count=count_distinct(`d``) | eval v=1 | stats u=count_distinct(``h`), "
            "`e`` | eval y=1 | stats z=count() by ``f`=values(`e`` | eval y=1 | stats z=count() by ``f`) "
            "by timebucket, `c`` | eval x=1 | stats w=count() by ``g`\n"
            "| where value_count < 10"
        ]
    )
