import pytest
from sigma.collection import SigmaCollection
from sigma.backends.elasticsearch.elasticsearch_esql import ESQLBackend
from sigma.processing.pipeline import ProcessingPipeline
from tests.test_backend_elasticsearch_esql import esql_backend


def test_event_count_correlation_rule_stats_query(esql_backend: ESQLBackend):
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule
name: base_rule
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB: value2
    condition: selection
---
title: Multiple occurrences of base event
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - fieldC
        - fieldD
    timespan: 15m
    condition:
        gte: 10
            """
    )
    assert esql_backend.convert(correlation_rule) == [
        """from * metadata _id, _index, _version | where to_lower(`fieldA`)=="value1" and to_lower(`fieldB`)=="value2"
| eval timebucket=date_trunc(15minutes, @timestamp) | stats event_count=count() by timebucket, `fieldC`, `fieldD`
| where event_count >= 10"""
    ]


def test_event_count_correlation_rule_stats_query_no_group_field(
    esql_backend: ESQLBackend,
):
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule
name: base_rule
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB: value2
    condition: selection
---
title: Multiple occurrences of base event
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    timespan: 15m
    condition:
        gte: 10
            """
    )
    assert esql_backend.convert(correlation_rule) == [
        """from * metadata _id, _index, _version | where to_lower(`fieldA`)=="value1" and to_lower(`fieldB`)=="value2"
| eval timebucket=date_trunc(15minutes, @timestamp) | stats event_count=count() by timebucket
| where event_count >= 10"""
    ]


def test_value_count_correlation_rule_stats_query(esql_backend):
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule
name: base_rule
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB: value2
    condition: selection
---
title: Multiple occurrences of base event
status: test
correlation:
    type: value_count
    rules:
        - base_rule
    group-by:
        - fieldC
    timespan: 15m
    condition:
        lt: 10
        field: fieldD
            """
    )
    assert esql_backend.convert(correlation_rule) == [
        """from * metadata _id, _index, _version | where to_lower(`fieldA`)=="value1" and to_lower(`fieldB`)=="value2"
| eval timebucket=date_trunc(15minutes, @timestamp) | stats value_count=count_distinct(`fieldD`) by timebucket, `fieldC`
| where value_count < 10"""
    ]


def test_temporal_correlation_rule_stats_query(esql_backend):
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule 1
name: base_rule_1
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB: value2
    condition: selection
---
title: Base rule 2
name: base_rule_2
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value3
        fieldB: value4
    condition: selection
---
title: Temporal correlation rule
status: test
correlation:
    type: temporal
    rules:
        - base_rule_1
        - base_rule_2
    group-by:
        - fieldC
    timespan: 15m
"""
    )
    assert esql_backend.convert(correlation_rule) == [
        """from * metadata _id, _index, _version | where (to_lower(`fieldA`)=="value1" and to_lower(`fieldB`)=="value2") or (to_lower(`fieldA`)=="value3" and to_lower(`fieldB`)=="value4")
| eval event_type=case(to_lower(`fieldA`)=="value1" and to_lower(`fieldB`)=="value2", "base_rule_1", to_lower(`fieldA`)=="value3" and to_lower(`fieldB`)=="value4", "base_rule_2")
| eval timebucket=date_trunc(15minutes, @timestamp) | stats event_type_count=count_distinct(event_type) by timebucket, `fieldC`
| where event_type_count >= 2"""
    ]


def test_temporal_correlation_rule_set_state_index():
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule 1
name: base_rule_1
status: test
logsource:
    category: test
    product: product1
detection:
    selection:
        fieldA: value1
        fieldB: value2
    condition: selection
---
title: Base rule 2
name: base_rule_2
status: test
logsource:
    category: test
    product: product2
detection:
    selection:
        fieldA: value3
        fieldB: value4
    condition: selection
---
title: Temporal correlation rule
status: test
correlation:
    type: temporal
    rules:
        - base_rule_1
        - base_rule_2
    group-by:
        - fieldC
    timespan: 15m
"""
    )
    assert ESQLBackend(
        processing_pipeline=ProcessingPipeline.from_yaml(
        """
name: test
transformations:
    - id: set_state_index
      type: set_state
      key: index
      val: logs-product1-*
      rule_conditions:
        - type: logsource
          category: test
          product: product1
    - id: set_state_index
      type: set_state
      key: index
      val: logs-product2-*
      rule_conditions:
        - type: logsource
          category: test
          product: product2
"""
    )).convert(correlation_rule) == [
        """from logs-product1-*,logs-product2-* metadata _id, _index, _version | where (to_lower(`fieldA`)=="value1" and to_lower(`fieldB`)=="value2") or (to_lower(`fieldA`)=="value3" and to_lower(`fieldB`)=="value4")
| eval event_type=case(to_lower(`fieldA`)=="value1" and to_lower(`fieldB`)=="value2", "base_rule_1", to_lower(`fieldA`)=="value3" and to_lower(`fieldB`)=="value4", "base_rule_2")
| eval timebucket=date_trunc(15minutes, @timestamp) | stats event_type_count=count_distinct(event_type) by timebucket, `fieldC`
| where event_type_count >= 2"""
    ]


def test_event_count_correlation_with_fields_in_correlation_rule(esql_backend: ESQLBackend):
    correlation_rule = SigmaCollection.from_yaml(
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
---
title: Multiple occurrences of base event
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - fieldC
    timespan: 5m
    condition:
        gte: 10
fields:
    - fieldD
    - fieldE
        """
    )
    assert esql_backend.convert(correlation_rule) == [
        """from * metadata _id, _index, _version | where to_lower(`fieldA`)=="value1"
| eval timebucket=date_trunc(5minutes, @timestamp) | stats event_count=count() by timebucket, `fieldC`
| where event_count >= 10"""
    ]


def test_event_count_correlation_with_fields_in_referenced_rule(esql_backend: ESQLBackend):
    correlation_rule = SigmaCollection.from_yaml(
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
    - fieldD
---
title: Multiple occurrences of base event
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - fieldC
    timespan: 5m
    condition:
        gte: 10
        """
    )
    assert esql_backend.convert(correlation_rule) == [
        """from * metadata _id, _index, _version | where to_lower(`fieldA`)=="value1"
| eval timebucket=date_trunc(5minutes, @timestamp) | stats event_count=count(), `fieldD`=values(`fieldD`) by timebucket, `fieldC`
| where event_count >= 10"""
    ]


def test_event_count_correlation_fields_exclude_groupby(esql_backend: ESQLBackend):
    correlation_rule = SigmaCollection.from_yaml(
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
    - fieldC
    - fieldD
---
title: Multiple occurrences of base event
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - fieldC
    timespan: 5m
    condition:
        gte: 10
        """
    )
    assert esql_backend.convert(correlation_rule) == [
        """from * metadata _id, _index, _version | where to_lower(`fieldA`)=="value1"
| eval timebucket=date_trunc(5minutes, @timestamp) | stats event_count=count(), `fieldD`=values(`fieldD`) by timebucket, `fieldC`
| where event_count >= 10"""
    ]


def test_event_count_correlation_no_fields_no_values(esql_backend: ESQLBackend):
    correlation_rule = SigmaCollection.from_yaml(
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
---
title: Multiple occurrences of base event
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - fieldC
    timespan: 5m
    condition:
        gte: 10
        """
    )
    assert esql_backend.convert(correlation_rule) == [
        """from * metadata _id, _index, _version | where to_lower(`fieldA`)=="value1"
| eval timebucket=date_trunc(5minutes, @timestamp) | stats event_count=count() by timebucket, `fieldC`
| where event_count >= 10"""
    ]


def test_value_count_correlation_with_fields(esql_backend: ESQLBackend):
    correlation_rule = SigmaCollection.from_yaml(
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
    - fieldE
---
title: Multiple occurrences of base event
status: test
correlation:
    type: value_count
    rules:
        - base_rule
    group-by:
        - fieldC
    timespan: 5m
    condition:
        lt: 10
        field: fieldD
        """
    )
    assert esql_backend.convert(correlation_rule) == [
        """from * metadata _id, _index, _version | where to_lower(`fieldA`)=="value1"
| eval timebucket=date_trunc(5minutes, @timestamp) | stats value_count=count_distinct(`fieldD`), `fieldE`=values(`fieldE`) by timebucket, `fieldC`
| where value_count < 10"""
    ]


def test_temporal_correlation_with_fields(esql_backend: ESQLBackend):
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule 1
name: base_rule_1
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
    condition: selection
fields:
    - fieldD
---
title: Base rule 2
name: base_rule_2
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value2
    condition: selection
---
title: Temporal correlation rule
status: test
correlation:
    type: temporal
    rules:
        - base_rule_1
        - base_rule_2
    group-by:
        - fieldC
    timespan: 5m
        """
    )
    assert esql_backend.convert(correlation_rule) == [
        """from * metadata _id, _index, _version | where (to_lower(`fieldA`)=="value1") or (to_lower(`fieldA`)=="value2")
| eval event_type=case(to_lower(`fieldA`)=="value1", "base_rule_1", to_lower(`fieldA`)=="value2", "base_rule_2")
| eval timebucket=date_trunc(5minutes, @timestamp) | stats event_type_count=count_distinct(event_type), `fieldD`=values(`fieldD`) by timebucket, `fieldC`
| where event_type_count >= 2"""
    ]
