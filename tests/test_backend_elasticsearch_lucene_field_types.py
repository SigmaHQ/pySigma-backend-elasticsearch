"""Field type dependent query generation with the set_elastic_type transformation."""

import json

import pytest
import yaml

from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.elasticsearch.elasticsearch_elastalert import ElastalertBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaConfigurationError
from sigma.pipelines.elasticsearch import SetElasticTypeTransformation
from sigma.pipelines.elasticsearch.transformations import ELASTIC_FIELD_TYPES_STATE_KEY
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.processing.conditions import IncludeFieldCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline


def types_pipeline(field_types: dict) -> ProcessingPipeline:
    return ProcessingPipeline(
        name="field types",
        priority=100,
        items=[
            ProcessingItem(
                identifier=f"elastic_type_{field}",
                transformation=SetElasticTypeTransformation(elastic_type),
                field_name_conditions=[IncludeFieldCondition(fields=[field])],
            )
            for field, elastic_type in field_types.items()
        ],
    )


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


def convert(elastic_type, field, value, backend=LuceneBackend):
    pipeline = types_pipeline({"fieldA": elastic_type}) if elastic_type else None
    return backend(pipeline).convert(item(field, value))[0]


# Sigma field with modifiers, value, query for keyword/wildcard fields, query for text fields
CASES = [
    ("fieldA", "valueA", "fieldA:valueA", 'fieldA:"valueA"'),
    (
        "fieldA",
        "Microsoft-Windows-Sysmon/Operational",
        "fieldA:Microsoft\\-Windows\\-Sysmon\\/Operational",
        'fieldA:"Microsoft-Windows-Sysmon/Operational"',
    ),
    # whitespace
    (
        "fieldA",
        "value with spaces",
        'fieldA:"value with spaces"',
        'fieldA:"value with spaces"',
    ),
    (
        "fieldA|contains",
        "with spaces",
        "fieldA:*with\\ spaces*",
        'fieldA:"with spaces"',
    ),
    ("fieldA|startswith", "value with", "fieldA:value\\ with*", 'fieldA:"value with"'),
    ("fieldA|endswith", "with spaces", "fieldA:*with\\ spaces", 'fieldA:"with spaces"'),
    ("fieldA", "a\tb", "fieldA:a\\\tb", 'fieldA:"a\tb"'),
    # backslashes
    (
        "fieldA",
        "C:\\Windows\\System32\\cmd.exe",
        "fieldA:C\\:\\\\Windows\\\\System32\\\\cmd.exe",
        'fieldA:"C:\\\\Windows\\\\System32\\\\cmd.exe"',
    ),
    ("fieldA", "C:\\Temp\\", "fieldA:C\\:\\\\Temp\\\\", 'fieldA:"C:\\\\Temp\\\\"'),
    ("fieldA|endswith", "\\cmd.exe", "fieldA:*\\\\cmd.exe", 'fieldA:"\\\\cmd.exe"'),
    (
        "fieldA|contains",
        "\\System32\\",
        "fieldA:*\\\\System32\\\\*",
        'fieldA:"\\\\System32\\\\"',
    ),
    (
        "fieldA|contains",
        "\\cmd.exe /c",
        "fieldA:*\\\\cmd.exe\\ \\/c*",
        'fieldA:"\\\\cmd.exe /c"',
    ),
    # wildcards
    (
        "fieldA",
        "C:\\Windows\\\\*\\cmd.exe",
        "fieldA:C\\:\\\\Windows\\\\*\\\\cmd.exe",
        'fieldA:("C:\\\\Windows\\\\" AND "\\\\cmd.exe")',
    ),
    ("fieldA", "value?", "fieldA:value?", "fieldA:value?"),
    ("fieldA", "val*A", "fieldA:val*A", "fieldA:(val* AND *A)"),
    ("fieldA|startswith", "value", "fieldA:value*", "fieldA:value*"),
    ("fieldA|contains", "md.ex", "fieldA:*md.ex*", "fieldA:*md.ex*"),
    ("fieldA", "*with*spaces", "fieldA:*with*spaces", "fieldA:(*with* AND *spaces)"),
    (
        "fieldA",
        "*with spaces*value",
        "fieldA:*with\\ spaces*value",
        'fieldA:("with spaces" AND *value)',
    ),
    ("fieldA", "a b?c", "fieldA:a\\ b?c", 'fieldA:("a b" AND "c")'),
    ("fieldA", "*", "fieldA:*", "fieldA:*"),
    ("fieldA", "* - *", "fieldA:*\\ \\-\\ *", "fieldA:*"),
    # escaped wildcard and quotes
    ("fieldA", "literal\\*star", "fieldA:literal\\*star", 'fieldA:"literal*star"'),
    (
        "fieldA",
        'quote "inside" value',
        'fieldA:"quote \\"inside\\" value"',
        'fieldA:"quote \\"inside\\" value"',
    ),
    # value lists
    (
        "fieldA",
        ["valueA", "value with spaces"],
        'fieldA:(valueA OR "value with spaces")',
        'fieldA:("valueA" OR "value with spaces")',
    ),
    (
        "fieldA|contains",
        ["\\System32\\", "whoami"],
        "fieldA:(*\\\\System32\\\\* OR *whoami*)",
        'fieldA:("\\\\System32\\\\" OR *whoami*)',
    ),
    ("fieldA", ["value", 123], "fieldA:(value OR 123)", 'fieldA:("value" OR 123)'),
]


@pytest.mark.parametrize("elastic_type", ["keyword", "constant_keyword", "wildcard"])
@pytest.mark.parametrize("field,value,exact_query,text_query", CASES)
def test_lucene_exact_field_types(elastic_type, field, value, exact_query, text_query):
    assert convert(elastic_type, field, value) == exact_query


@pytest.mark.parametrize("field,value,exact_query,text_query", CASES)
def test_lucene_without_field_type_unchanged(field, value, exact_query, text_query):
    assert convert(None, field, value) == exact_query


@pytest.mark.parametrize("elastic_type", ["text", "match_only_text"])
@pytest.mark.parametrize("field,value,exact_query,text_query", CASES)
def test_lucene_analyzed_field_types(
    elastic_type, field, value, exact_query, text_query
):
    assert convert(elastic_type, field, value) == text_query


def test_lucene_text_type_other_values_unchanged():
    assert (
        LuceneBackend(types_pipeline({"fieldA": "text"})).convert(rule("""    sel:
        fieldA|re: 'foo.*bar'
    num:
        fieldA: 123
    exists:
        fieldA|exists: true
    keywords:
        - 'with spaces'
    condition: sel and num and exists and keywords"""))
        == [
            "fieldA:/.*(foo.*bar).*/ AND fieldA:123 AND _exists_:fieldA AND *with\\ spaces*"
        ]
    )


def test_lucene_text_type_only_for_matched_fields():
    assert LuceneBackend(types_pipeline({"fieldA": "text"})).convert(rule("""    sel:
        fieldA: a-b
        fieldB: a-b
    condition: sel""")) == ['fieldA:"a-b" AND fieldB:a\\-b']


def test_lucene_text_type_field_with_special_characters():
    assert LuceneBackend(types_pipeline({"field name": "text"})).convert(
        item("field name", "a-b")
    ) == ['field\\ name:"a-b"']


def test_lucene_text_type_without_field_name_conditions_applies_to_all_fields():
    pipeline = ProcessingPipeline(
        items=[ProcessingItem(transformation=SetElasticTypeTransformation("text"))]
    )
    assert LuceneBackend(pipeline).convert(rule("""    sel:
        fieldA: a-b
        fieldB|contains: c d
    condition: sel""")) == ['fieldA:"a-b" AND fieldB:"c d"']


def test_lucene_text_type_last_transformation_wins():
    pipeline = types_pipeline({"fieldA": "text"}) + types_pipeline(
        {"fieldA": "keyword"}
    )
    assert LuceneBackend(pipeline).convert(item("fieldA", "a-b")) == ["fieldA:a\\-b"]


def test_lucene_text_type_state_per_rule():
    pipeline = types_pipeline({"fieldA": "text"})
    collection = SigmaCollection.from_yaml("""
title: Test 1
status: test
logsource:
    product: test_product
detection:
    sel:
        fieldA: a-b
    condition: sel
---
title: Test 2
status: test
logsource:
    product: test_product
detection:
    sel:
        fieldB: a-b
    condition: sel
""")
    assert LuceneBackend(pipeline).convert(collection) == [
        'fieldA:"a-b"',
        "fieldB:a\\-b",
    ]
    assert pipeline.state == {}


def test_lucene_text_type_after_ecs_mapping():
    """Issue #128: logsource condition on the text field winlog.channel."""
    pipeline = ecs_windows() + types_pipeline({"winlog.channel": "text"})
    collection = SigmaCollection.from_yaml("""
title: Sysmon Configuration Change
status: test
logsource:
    product: windows
    service: sysmon
detection:
    selection:
        EventID: 16
    condition: selection
""")
    assert LuceneBackend(pipeline).convert(collection) == [
        'winlog.channel:"Microsoft-Windows-Sysmon/Operational" AND event.code:16'
    ]


def test_lucene_text_type_dsl_output():
    assert LuceneBackend(types_pipeline({"fieldA": "text"})).convert(
        item("fieldA|contains", "with spaces"), output_format="dsl_lucene"
    ) == [
        {
            "query": {
                "bool": {
                    "must": [
                        {
                            "query_string": {
                                "query": 'fieldA:"with spaces"',
                                "analyze_wildcard": True,
                            }
                        }
                    ]
                }
            }
        }
    ]


def test_elastalert_text_type():
    output = yaml.safe_load(
        ElastalertBackend(types_pipeline({"fieldA": "text"})).convert(
            item("fieldA|contains", "with spaces")
        )[0]
    )
    assert (
        output["filter"][0]["query"]["query_string"]["query"] == 'fieldA:"with spaces"'
    )


def test_set_elastic_type_yaml():
    pipeline = ProcessingPipeline.from_yaml("""
name: Field types
priority: 100
transformations:
  - id: text_fields
    type: set_elastic_type
    elastic_type: text
    field_name_conditions:
      - type: include_fields
        fields:
          - fieldA
""")
    assert pipeline.items[0].transformation == SetElasticTypeTransformation("text")
    assert LuceneBackend(pipeline).convert(item("fieldA", "a-b")) == ['fieldA:"a-b"']


def test_set_elastic_type_state():
    pipeline = types_pipeline({"fieldA": "text", "fieldB": "wildcard"})
    sigma_rule = rule("""    sel:
        fieldA: a
        fieldB: b
        fieldC: c
    condition: sel""").rules[0]
    pipeline.apply(sigma_rule)
    assert pipeline.state == {
        ELASTIC_FIELD_TYPES_STATE_KEY: {"fieldA": "text", "fieldB": "wildcard"}
    }
    assert pipeline.applied_ids == {"elastic_type_fieldA", "elastic_type_fieldB"}


def test_set_elastic_type_unbound_values_ignored():
    pipeline = ProcessingPipeline(
        items=[ProcessingItem(transformation=SetElasticTypeTransformation("text"))]
    )
    sigma_rule = rule("""    keywords:
        - foo
    condition: keywords""").rules[0]
    pipeline.apply(sigma_rule)
    assert pipeline.state == {}


def test_set_elastic_type_without_pipeline():
    sigma_rule = item("fieldA", "a").rules[0]
    SetElasticTypeTransformation("text").apply(sigma_rule)


def test_set_elastic_type_invalid_type():
    with pytest.raises(
        SigmaConfigurationError, match="Unsupported Elasticsearch field type 'long'"
    ):
        SetElasticTypeTransformation("long")


def test_set_elastic_type_yaml_missing_type():
    with pytest.raises(SigmaConfigurationError, match="elastic_type"):
        ProcessingPipeline.from_yaml("""
name: Field types
transformations:
  - type: set_elastic_type
""")


def test_negative_number_in_list_on_analyzed_field():
    assert convert("text", "fieldA", [-5, 3, "value"]) == r'fieldA:(\-5 OR 3 OR "value")'
