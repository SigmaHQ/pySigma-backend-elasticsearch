import pytest
from sigma.collection import SigmaCollection
from sigma.backends.elasticsearch.elasticsearch_esql import ESQLBackend
from sigma.processing.pipeline import ProcessingPipeline
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError


@pytest.fixture
def esql_backend():
    return ESQLBackend()


def test_elasticsearch_esql_and_expression(esql_backend: ESQLBackend):
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """
            )
        )
        == [
            'from * metadata _id, _index, _version | where to_lower(`fieldA`)=="valuea" and to_lower(`fieldB`)=="valueb"'
        ]
    )


def test_elasticsearch_esql_or_expression(esql_backend: ESQLBackend):
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA
                sel2:
                    fieldB: valueB
                condition: 1 of sel*
        """
            )
        )
        == [
            'from * metadata _id, _index, _version | where to_lower(`fieldA`)=="valuea" or to_lower(`fieldB`)=="valueb"'
        ]
    )


def test_elasticsearch_esql_and_or_expression(esql_backend: ESQLBackend):
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA1
                        - valueA2
                    fieldB:
                        - valueB1
                        - valueB2
                condition: sel
        """
            )
        )
        == [
            'from * metadata _id, _index, _version | where (to_lower(`fieldA`) in ("valuea1", "valuea2")) and (to_lower(`fieldB`) in ("valueb1", "valueb2"))'
        ]
    )


def test_elasticsearch_esql_or_and_expression(esql_backend: ESQLBackend):
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA1
                    fieldB: valueB1
                sel2:
                    fieldA: valueA2
                    fieldB: valueB2
                condition: 1 of sel*
        """
            )
        )
        == [
            'from * metadata _id, _index, _version | where to_lower(`fieldA`)=="valuea1" and to_lower(`fieldB`)=="valueb1" or to_lower(`fieldA`)=="valuea2" and to_lower(`fieldB`)=="valueb2"'
        ]
    )


def test_elasticsearch_esql_in_expression(esql_backend: ESQLBackend):
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA
                        - valueB
                        - valueC
                condition: sel
        """
            )
        )
        == [
            'from * metadata _id, _index, _version | where to_lower(`fieldA`) in ("valuea", "valueb", "valuec")'
        ]
    )


def test_elasticsearch_esql_wildcard_expressions(esql_backend: ESQLBackend):
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - "val*A"
                        - "*valueB"
                        - "valueC*"
                condition: sel
        """
            )
        )
        == [
            'from * metadata _id, _index, _version | where to_lower(`fieldA`) like "val*a" or ends_with(to_lower(`fieldA`), "valueb") or starts_with(to_lower(`fieldA`), "valuec")'
        ]
    )


def test_elasticsearch_esql_like_backslash(esql_backend: ESQLBackend):
    # LIKE treats \ as an escape character, so a literal backslash is \\ in the
    # pattern and \\\\ in the ES|QL string literal.
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    Image|contains: '\Users\Public\'
                condition: sel
        """
            )
        )
        == [
            r'from * metadata _id, _index, _version | where to_lower(`Image`) like "*\\\\users\\\\public\\\\*"'
        ]
    )


def test_elasticsearch_esql_like_literal_wildcards(esql_backend: ESQLBackend):
    # Escaped * and ? in Sigma are literal characters and must be escaped in the
    # LIKE pattern; the unescaped * stays a wildcard.
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 'a\*b\?c*d'
                condition: sel
        """
            )
        )
        == [r'from * metadata _id, _index, _version | where to_lower(`fieldA`) like "a\\*b\\?c*d"']
    )


def test_elasticsearch_esql_backslash_without_like(esql_backend: ESQLBackend):
    # ==, starts_with() and ends_with() don't use LIKE escaping.
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    - Image: 'C:\Users\Public\a.exe'
                    - Image|startswith: 'C:\Users\'
                    - Image|endswith: '\Public\a.exe'
                condition: sel
        """
            )
        )
        == [
            r'from * metadata _id, _index, _version | where to_lower(`Image`)=="c:\\users\\public\\a.exe" or starts_with(to_lower(`Image`), "c:\\users\\") or ends_with(to_lower(`Image`), "\\public\\a.exe")'
        ]
    )


def test_elasticsearch_esql_literal_wildcards_not_escaped(esql_backend: ESQLBackend):
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 'a\*b'
                    fieldB: 'a\?b'
                    fieldC|startswith: 'a\*b'
                    fieldD|endswith: 'a\?b'
                    fieldE:
                        - 'a\*b'
                        - 'c\?d'
                condition: sel
        """
            )
        )
        == [
            'from * metadata _id, _index, _version | where to_lower(`fieldA`)=="a*b" and to_lower(`fieldB`)=="a?b" and starts_with(to_lower(`fieldC`), "a*b") and ends_with(to_lower(`fieldD`), "a?b") and (to_lower(`fieldE`) in ("a*b", "c?d"))'
        ]
    )


def test_elasticsearch_esql_literal_backslash_and_quote_escaped(esql_backend: ESQLBackend):
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 'C:\Windows\cmd.exe'
                    fieldB|endswith: '\cmd.exe'
                    fieldC: 'a"b'
                condition: sel
        """
            )
        )
        == [
            r'from * metadata _id, _index, _version | where to_lower(`fieldA`)=="c:\\windows\\cmd.exe" and ends_with(to_lower(`fieldB`), "\\cmd.exe") and to_lower(`fieldC`)=="a\"b"'
        ]
    )


def test_elasticsearch_esql_case_insensitive_default(esql_backend: ESQLBackend):
    # Sigma matches strings case-insensitively by default: the field is lowered
    # with to_lower() and compared with the lowercased value.
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: ValueA
                    fieldB|startswith: 'C:\Windows\'
                    fieldC|endswith: '\Cmd.EXE'
                    fieldD|contains: 'SomeThing'
                    fieldE: 'A*B?C'
                    field name: Value
                condition: sel
        """
            )
        )
        == [
            r'from * metadata _id, _index, _version | where to_lower(`fieldA`)=="valuea" and starts_with(to_lower(`fieldB`), "c:\\windows\\") and ends_with(to_lower(`fieldC`), "\\cmd.exe") and to_lower(`fieldD`) like "*something*" and to_lower(`fieldE`) like "a*b?c" and to_lower(`field name`)=="value"'
        ]
    )


def test_elasticsearch_esql_case_insensitive_without_letters(
    esql_backend: ESQLBackend,
):
    # Values without letters are not affected by case, so the field is compared as it
    # is. to_lower() would fail on numeric or IP fields.
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: '4624'
                    fieldB: 10.0.0.1
                    fieldC|startswith: '192.168.'
                    fieldD:
                        - '1'
                        - 2
                condition: sel
        """
            )
        )
        == [
            'from * metadata _id, _index, _version | where `fieldA`=="4624" and `fieldB`=="10.0.0.1" and starts_with(`fieldC`, "192.168.") and (`fieldD` in ("1", 2))'
        ]
    )


def test_elasticsearch_esql_case_insensitive_in_expression(
    esql_backend: ESQLBackend,
):
    # A list with letters is compared lowered; numbers can't be compared with a lowered
    # string field, so a list mixing both is not converted into an in-expression.
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA:
                        - ValueA
                        - '123'
                sel2:
                    fieldB:
                        - ValueB
                        - 123
                condition: sel1 and sel2
        """
            )
        )
        == [
            'from * metadata _id, _index, _version | where (to_lower(`fieldA`) in ("valuea", "123")) and (to_lower(`fieldB`)=="valueb" or `fieldB`==123)'
        ]
    )


def test_elasticsearch_esql_cased(esql_backend: ESQLBackend):
    # |cased keeps the value and ES|QL's case-sensitive comparison.
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|cased: ValueA
                    fieldB|cased|startswith: 'C:\Windows\'
                    fieldC|cased|endswith: '\Cmd.EXE'
                    fieldD|cased|contains: 'Some\Thing'
                    fieldE|cased: 'A*B?C'
                condition: sel
        """
            )
        )
        == [
            r'from * metadata _id, _index, _version | where `fieldA`=="ValueA" and starts_with(`fieldB`, "C:\\Windows\\") and ends_with(`fieldC`, "\\Cmd.EXE") and `fieldD` like "*Some\\\\Thing*" and `fieldE` like "A*B?C"'
        ]
    )


def test_elasticsearch_esql_cased_in_expression(esql_backend: ESQLBackend):
    # A |cased list stays an in-expression without to_lower(). |cased and default
    # values are never mixed in one list.
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA|cased:
                        - ValueA
                        - ValueB
                sel2:
                    fieldB|cased: ValueC
                sel3:
                    fieldB: ValueD
                condition: sel1 and (sel2 or sel3)
        """
            )
        )
        == [
            'from * metadata _id, _index, _version | where (`fieldA` in ("ValueA", "ValueB")) and (`fieldB`=="ValueC" or to_lower(`fieldB`)=="valued")'
        ]
    )


def test_elasticsearch_esql_regex_query(esql_backend: ESQLBackend):
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: "foo.*bar"
                    fieldB: foo
                condition: sel
        """
            )
        )
        == [
            'from * metadata _id, _index, _version | where `fieldA` rlike ".*(foo.*bar).*" and to_lower(`fieldB`)=="foo"'
        ]
    )


def test_elasticsearch_esql_cidr_query(esql_backend: ESQLBackend):
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|cidr: 192.168.0.0/16
                condition: sel
        """
            )
        )
        == [
            'from * metadata _id, _index, _version | where cidr_match(`field`, "192.168.0.0/16")'
        ]
    )


@pytest.mark.parametrize(
    "modifier,expected",
    [
        ("", r'to_lower(`s`)=="line1\nline2\rcr"'),
        ("|contains", r'to_lower(`s`) like "*line1\nline2\rcr*"'),
        ("|startswith", r'starts_with(to_lower(`s`), "line1\nline2\rcr")'),
        ("|re", r'`s` rlike ".*(line1\nline2\rcr).*"'),
    ],
)
def test_elasticsearch_esql_line_breaks(esql_backend: ESQLBackend, modifier, expected):
    """ES|QL rejects raw line breaks in strings, they are written as \\n and \\r."""
    rule = SigmaCollection.from_yaml(
        f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    s{modifier}: "line1\\nline2\\rcr"
                condition: sel
        """
    )
    assert esql_backend.convert(rule) == [
        f"from * metadata _id, _index, _version | where {expected}"
    ]


def test_elasticsearch_esql_field_name_with_whitespace(esql_backend: ESQLBackend):
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field name: value
                condition: sel
        """
            )
        )
        == ['from * metadata _id, _index, _version | where to_lower(`field name`)=="value"']
    )


def test_elasticsearch_esql_set_state_index_string(esql_backend: ESQLBackend):
    assert (
        ESQLBackend(
            processing_pipeline=ProcessingPipeline.from_yaml(
                """
                name: test
                priority: 30
                transformations:
                  - id: set_state_index
                    type: set_state
                    key: index
                    val: logs-test-*
                    rule_conditions:
                      - type: logsource
                        category: test_category
                        product: test_product
        """
            )
        ).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """
            )
        )
        == [
            'from logs-test-* metadata _id, _index, _version | where to_lower(`fieldA`)=="valuea" and to_lower(`fieldB`)=="valueb"'
        ]
    )


def test_elasticsearch_esql_set_state_index_list(esql_backend: ESQLBackend):
    assert (
        ESQLBackend(
            processing_pipeline=ProcessingPipeline.from_yaml(
                """
                name: test
                priority: 30
                transformations:
                  - id: set_state_index
                    type: set_state
                    key: index
                    val:
                      - logs-test1-*
                      - logs-test2-*
                    rule_conditions:
                      - type: logsource
                        category: test_category
                        product: test_product
        """
            )
        ).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """
            )
        )
        == [
            'from logs-test1-*,logs-test2-* metadata _id, _index, _version | where to_lower(`fieldA`)=="valuea" and to_lower(`fieldB`)=="valueb"'
        ]
    )


def test_elasticsearch_esql_set_state_index_list_correlation_rule(
    esql_backend: ESQLBackend,
):
    assert (
        ESQLBackend(
            processing_pipeline=ProcessingPipeline.from_yaml(
                """
                name: test-pipeline
                priority: 30
                transformations:
                  - id: set_state_index_one_logsource
                    type: set_state
                    key: index
                    val:
                      - logs-test1-*
                      - logs-test2-*
                    rule_conditions:
                      - type: logsource
                        category: test_category
                        product: test_product
                  - id: set_state_index_other_logsource
                    type: set_state
                    key: index
                    val: "logs-test3-*"
                    rule_conditions:
                    - type: logsource
                      category: other_log_source
        """
            )
        ).convert(
            SigmaCollection.from_yaml(
                """
title: Correlation_Test_Multiple_Log_Sources
correlation:
  type: value_count
  rules:
    - rule_for_one_log_source
    - rule_for_other_source
  group-by:
    - field
  timespan: 15m
  condition:
    field: User
    gt: 5
---
title: Test_Rule_One
status: test
name: rule_for_one_log_source
logsource:
  category: test_category
  product: test_product
detection:
  sel:
    fieldA: valueA
  condition: sel
---
title: Test_Rule_Two
name: rule_for_other_source
logsource:
  category: other_log_source
detection:
  selection:
    fieldB: valueB
  condition: selection
        """
            )
        )
        == [
            'from logs-test1-*,logs-test2-*,logs-test3-* metadata _id, _index, _version | where (to_lower(`fieldA`)=="valuea") or (to_lower(`fieldB`)=="valueb")\n| eval timebucket=date_trunc(15minutes, @timestamp) | stats value_count=count_distinct(`User`) by timebucket, `field`\n| where value_count > 5'
        ]
    )


def test_elasticsearch_esql_set_state_index_list_single(esql_backend: ESQLBackend):
    assert (
        ESQLBackend(
            processing_pipeline=ProcessingPipeline.from_yaml(
                """
                name: test
                priority: 30
                transformations:
                  - id: set_state_index
                    type: set_state
                    key: index
                    val:
                      - logs-test-*
                    rule_conditions:
                      - type: logsource
                        category: test_category
                        product: test_product
        """
            )
        ).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """
            )
        )
        == [
            'from logs-test-* metadata _id, _index, _version | where to_lower(`fieldA`)=="valuea" and to_lower(`fieldB`)=="valueb"'
        ]
    )


def test_elasticsearch_esql_set_state_index_list_deduplicate(esql_backend: ESQLBackend):
    assert (
        ESQLBackend(
            processing_pipeline=ProcessingPipeline.from_yaml(
                """
                name: test
                priority: 30
                transformations:
                  - id: set_state_index
                    type: set_state
                    key: index
                    val:
                      - logs-test-*
                      - logs-test-*
                    rule_conditions:
                      - type: logsource
                        category: test_category
                        product: test_product
        """
            )
        ).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """
            )
        )
        == [
            'from logs-test-* metadata _id, _index, _version | where to_lower(`fieldA`)=="valuea" and to_lower(`fieldB`)=="valueb"'
        ]
    )


def test_elasticsearch_esql_set_state_index_list_wildcard(esql_backend: ESQLBackend):
    assert (
        ESQLBackend(
            processing_pipeline=ProcessingPipeline.from_yaml(
                """
                name: test
                priority: 30
                transformations:
                  - id: set_state_index
                    type: set_state
                    key: index
                    val:
                      - logs-test-*
                      - "*"
                    rule_conditions:
                      - type: logsource
                        category: test_category
                        product: test_product
        """
            )
        ).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """
            )
        )
        == [
            'from * metadata _id, _index, _version | where to_lower(`fieldA`)=="valuea" and to_lower(`fieldB`)=="valueb"'
        ]
    )


def test_elasticsearch_esql_ndjson(esql_backend: ESQLBackend):
    """Test for NDJSON output with embedded query string query."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """
    )
    result = esql_backend.convert(rule, output_format="kibana_ndjson")
    assert result[0] == {
        "attributes": {
            "columns": [],
            "description": "No description",
            "grid": {},
            "hideChart": False,
            "isTextBasedQuery": True,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": '{"query": {"esql": "from * metadata _id, _index, _version | where to_lower(`fieldA`)==\\"valuea\\" and to_lower(`fieldB`)==\\"valueb\\""}, "index": {"title": "*", "timeFieldName": "@timestamp", "sourceFilters": [], "type": "esql", "fieldFormats": {}, "runtimeFieldMap": {}, "allowNoIndex": false, "name": "*", "allowHidden": false}, "filter": []}'
            },
            "sort": [["@timestamp", "desc"]],
            "timeRestore": False,
            "title": "SIGMA - Test",
            "usesAdHocDataView": False,
        },
        "id": "None",
        "managed": False,
        "references": [],
        "type": "search",
        "typeMigrationVersion": "10.2.0",
    }


def test_elasticsearch_esql_siemrule(esql_backend: ESQLBackend):
    """Test for NDJSON output with embedded query string query."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            id: c277adc0-f0c4-42e1-af9d-fab062992156
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """
    )
    result = esql_backend.convert(rule, output_format="siem_rule")
    assert result[0] == {
        "name": "SIGMA - Test",
        "tags": [],
        "enabled": True,
        "consumer": "siem",
        "throttle": None,
        "schedule": {"interval": "5m"},
        "params": {
            "author": [],
            "description": "No description",
            "ruleId": "c277adc0-f0c4-42e1-af9d-fab062992156",
            "falsePositives": [],
            "from": "now-5m-1m",
            "immutable": False,
            "license": "DRL",
            "outputIndex": "",
            "maxSignals": 100,
            "relatedIntegrations": [],
            "requiredFields": [],
            "riskScore": 21,
            "riskScoreMapping": [],
            "setup": "",
            "severity": "low",
            "severityMapping": [],
            "threat": [],
            "to": "now",
            "references": [],
            "version": 1,
            "exceptionsList": [],
            "type": "esql",
            "language": "esql",
            "query": 'from * metadata _id, _index, _version | where to_lower(`fieldA`)=="valuea" and to_lower(`fieldB`)=="valueb"',
        },
        "rule_type_id": "siem.esqlRule",
        "notify_when": "onActiveAlert",
        "actions": [],
    }


def test_elasticsearch_esql_siemrule_ndjson(esql_backend: ESQLBackend):
    """Test for NDJSON output with embedded query string query."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            id: c277adc0-f0c4-42e1-af9d-fab062992156
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """
    )
    result = esql_backend.convert(rule, output_format="siem_rule_ndjson")
    assert result[0] == {
        "id": "c277adc0-f0c4-42e1-af9d-fab062992156",
        "name": "SIGMA - Test",
        "tags": [],
        "interval": "5m",
        "enabled": True,
        "description": "No description",
        "risk_score": 21,
        "severity": "low",
        "note": "",
        "license": "DRL",
        "output_index": "",
        "author": [],
        "false_positives": [],
        "from": "now-5m-1m",
        "rule_id": "c277adc0-f0c4-42e1-af9d-fab062992156",
        "max_signals": 100,
        "risk_score_mapping": [],
        "severity_mapping": [],
        "threat": [],
        "to": "now",
        "references": [],
        "version": 1,
        "exceptions_list": [],
        "immutable": False,
        "related_integrations": [],
        "required_fields": [],
        "setup": "",
        "type": "esql",
        "language": "esql",
        "query": 'from * metadata _id, _index, _version | where to_lower(`fieldA`)=="valuea" and to_lower(`fieldB`)=="valueb"',
        "actions": [],
    }


def test_elasticsearch_esql_siemrule_ndjson_with_threat(esql_backend: ESQLBackend):
    """Test for NDJSON output with embedded query string query."""
    rule = SigmaCollection.from_yaml(
        """
title: Test
id: c277adc0-f0c4-42e1-af9d-fab062992156
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        fieldA: valueA
        fieldB: valueB
    condition: sel
tags:
    - attack.execution
    - attack.t1059.001
    - attack.stealth
    - attack.t1027
        """
    )
    result = esql_backend.convert(rule, output_format="siem_rule_ndjson")
    assert result[0] == {
        "id": "c277adc0-f0c4-42e1-af9d-fab062992156",
        "name": "SIGMA - Test",
        "tags": [
            "attack-execution",
            "attack-t1059.001",
            "attack-stealth",
            "attack-t1027",
        ],
        "interval": "5m",
        "enabled": True,
        "description": "No description",
        "risk_score": 21,
        "severity": "low",
        "note": "",
        "license": "DRL",
        "output_index": "",
        "author": [],
        "false_positives": [],
        "from": "now-5m-1m",
        "rule_id": "c277adc0-f0c4-42e1-af9d-fab062992156",
        "max_signals": 100,
        "risk_score_mapping": [],
        "severity_mapping": [],
        "threat": [
            {
                "tactic": {
                    "id": "TA0002",
                    "reference": "https://attack.mitre.org/tactics/TA0002",
                    "name": "Execution",
                },
                "framework": "MITRE ATT&CK",
                "technique": [
                    {
                        "id": "T1059",
                        "reference": "https://attack.mitre.org/techniques/T1059",
                        "name": "Command and Scripting Interpreter",
                        "subtechnique": [
                            {
                                "id": "T1059.001",
                                "reference": "https://attack.mitre.org/techniques/T1059/001",
                                "name": "PowerShell",
                            }
                        ],
                    }
                ],
            },
            {
                "tactic": {
                    "id": "TA0005",
                    "reference": "https://attack.mitre.org/tactics/TA0005",
                    "name": "Stealth",
                },
                "framework": "MITRE ATT&CK",
                "technique": [
                    {
                        "id": "T1027",
                        "reference": "https://attack.mitre.org/techniques/T1027",
                        "name": "Obfuscated Files or Information",
                        "subtechnique": [],
                    }
                ],
            },
        ],
        "to": "now",
        "references": [],
        "version": 1,
        "exceptions_list": [],
        "immutable": False,
        "related_integrations": [],
        "required_fields": [],
        "setup": "",
        "type": "esql",
        "language": "esql",
        "query": 'from * metadata _id, _index, _version | where to_lower(`fieldA`)=="valuea" and to_lower(`fieldB`)=="valueb"',
        "actions": [],
    }


@pytest.mark.parametrize(
    "level,severity",
    [
        ("informational", "low"),
        ("low", "low"),
        ("high", "high"),
        ("critical", "critical"),
    ],
)
@pytest.mark.parametrize("output_format", ["siem_rule", "siem_rule_ndjson"])
def test_elasticsearch_esql_siemrule_severity(
    esql_backend: ESQLBackend, output_format, level, severity
):
    """Kibana rule severities are low, medium, high and critical."""
    rule = SigmaCollection.from_yaml(
        f"""
            title: Test
            id: c277adc0-f0c4-42e1-af9d-fab062992156
            status: test
            level: {level}
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                condition: sel
        """
    )
    result = esql_backend.convert(rule, output_format=output_format)[0]
    params = result["params"] if output_format == "siem_rule" else result
    assert params["severity"] == severity


placeholder_rule = """
title: Test
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        fieldA|expand|contains: '%foo%'
    condition: sel
"""


def test_elasticsearch_esql_placeholder_in_like_unsupported(esql_backend: ESQLBackend):
    with pytest.raises(
        SigmaFeatureNotSupportedByBackendError, match="Placeholders in LIKE values"
    ):
        esql_backend.convert(SigmaCollection.from_yaml(placeholder_rule))


def test_elasticsearch_esql_placeholder_in_like_collect_errors():
    backend = ESQLBackend(collect_errors=True)
    assert backend.convert(SigmaCollection.from_yaml(placeholder_rule)) == []
    assert len(backend.errors) == 1
    assert isinstance(backend.errors[0][1], SigmaFeatureNotSupportedByBackendError)


def test_elasticsearch_esql_iso_datetime_not_lowered(esql_backend: ESQLBackend):
    # ISO 8601 timestamps contain letters, but they are matched against date fields,
    # which to_lower() does not accept. They are compared as they are.
    assert (
        esql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: '2037-09-13T02:48:05Z'
                sel2:
                    fieldB:
                        - '2037-09-13T02:48:05Z'
                        - '2037-09-13 02:48:05'
                sel3:
                    fieldC:
                        - '2037-09-13T02:48:05Z'
                        - ValueA
                condition: sel1 and sel2 and sel3
        """
            )
        )
        == [
            'from * metadata _id, _index, _version | where `fieldA`=="2037-09-13T02:48:05Z" and (`fieldB` in ("2037-09-13T02:48:05Z", "2037-09-13 02:48:05")) and (`fieldC`=="2037-09-13T02:48:05Z" or to_lower(`fieldC`)=="valuea")'
        ]
    )
