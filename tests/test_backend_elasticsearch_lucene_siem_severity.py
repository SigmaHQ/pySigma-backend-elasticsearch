"""Elastic Security knows the severities low, medium, high and critical only."""

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.elasticsearch import LuceneBackend


@pytest.fixture(name="backend")
def fixture_backend(monkeypatch):
    # The threat model loads MITRE ATT&CK data, which isn't needed here.
    monkeypatch.setattr(
        LuceneBackend, "finalize_output_threat_model", lambda self, tags: []
    )
    return LuceneBackend()


def rule(level: str) -> SigmaCollection:
    level_line = f"level: {level}" if level else ""
    return SigmaCollection.from_yaml(f"""
title: Test
id: c277adc0-f0c4-42e1-af9d-fab062992156
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        fieldA: valueA
    condition: sel
{level_line}
""")


@pytest.mark.parametrize(
    "level,severity",
    [
        ("informational", "low"),
        ("low", "low"),
        ("medium", "medium"),
        ("high", "high"),
        ("critical", "critical"),
        (None, "low"),
    ],
)
@pytest.mark.parametrize(
    "output_format,key",
    [("siem_rule_ndjson", None), ("siem_rule", "params")],
)
def test_lucene_siem_rule_severity(backend, level, severity, output_format, key):
    result = backend.convert(rule(level), output_format)[0]
    if key:
        result = result[key]
    assert result["severity"] == severity
