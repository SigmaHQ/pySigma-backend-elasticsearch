"""Correlation rules are rejected by output formats that can only embed a Lucene query string."""

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.elasticsearch import LuceneBackend

RULES = """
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
title: Event count correlation
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - fieldC
    timespan: 15m
    condition:
        gte: 10
"""


@pytest.mark.parametrize(
    "output_format", ["siem_rule", "siem_rule_ndjson", "kibana_ndjson"]
)
def test_lucene_correlation_rejected(output_format):
    with pytest.raises(
        SigmaFeatureNotSupportedByBackendError, match=f"'{output_format}'.*dsl_lucene"
    ):
        LuceneBackend().convert(SigmaCollection.from_yaml(RULES), output_format)


def test_lucene_correlation_dsl_lucene_still_supported():
    result = LuceneBackend().convert(SigmaCollection.from_yaml(RULES), "dsl_lucene")
    assert "by_fieldC" in result[0]["aggs"]


@pytest.mark.parametrize(
    "output_format", ["siem_rule", "siem_rule_ndjson", "kibana_ndjson"]
)
def test_lucene_plain_rule_still_supported(output_format):
    rule = SigmaCollection.from_yaml(RULES.split("---")[0])
    result = LuceneBackend().convert(rule, output_format)
    assert len(result) == 1
