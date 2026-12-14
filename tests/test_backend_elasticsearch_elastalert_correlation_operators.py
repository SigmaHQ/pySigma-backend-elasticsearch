"""ElastAlert correlation rules reject condition operators the rule types can't express."""

import pytest
import yaml
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.elasticsearch.elasticsearch_elastalert import ElastalertBackend


def rules(correlation_type: str, op: str) -> SigmaCollection:
    field = "        field: fieldB\n" if correlation_type == "value_count" else ""
    return SigmaCollection.from_yaml(f"""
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
title: Correlation
status: test
correlation:
    type: {correlation_type}
    rules:
        - base_rule
    group-by:
        - fieldC
    timespan: 15m
    condition:
        {op}: 10
{field}""")


@pytest.mark.parametrize("op", ["eq", "neq", "lt", "lte"])
def test_elastalert_event_count_operator_rejected(op):
    with pytest.raises(
        SigmaFeatureNotSupportedByBackendError, match="event count correlation"
    ):
        ElastalertBackend().convert(rules("event_count", op))


@pytest.mark.parametrize("op,num_events", [("gte", 10), ("gt", 11)])
def test_elastalert_event_count_operator_supported(op, num_events):
    output = yaml.safe_load(ElastalertBackend().convert(rules("event_count", op))[0])
    assert output["type"] == "frequency"
    assert output["num_events"] == num_events


@pytest.mark.parametrize("op", ["eq", "neq"])
def test_elastalert_value_count_operator_rejected(op):
    with pytest.raises(
        SigmaFeatureNotSupportedByBackendError, match="value count correlation"
    ):
        ElastalertBackend().convert(rules("value_count", op))


@pytest.mark.parametrize(
    "op,key,value",
    [
        ("gte", "max_threshold", 9),
        ("gt", "max_threshold", 10),
        ("lte", "min_threshold", 11),
        ("lt", "min_threshold", 10),
    ],
)
def test_elastalert_value_count_operator_supported(op, key, value):
    output = yaml.safe_load(ElastalertBackend().convert(rules("value_count", op))[0])
    assert output["type"] == "metric_aggregation"
    assert output[key] == value
