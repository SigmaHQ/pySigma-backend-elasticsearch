"""
Integration tests for queries generated for fields of different Elasticsearch types (set with the
set_elastic_type transformation) against a live Elasticsearch instance.

Every document stores the same value in a keyword, a wildcard and a text field, so each Sigma
detection is run against all three field types.
"""

import json
import time

import pytest
import requests
import urllib3
from requests.auth import HTTPBasicAuth

from sigma.backends.elasticsearch import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline

urllib3.disable_warnings()

INDEX = "test-field-types"

es_url = ""
es_creds = None


def es_available() -> bool:
    global es_url, es_creds
    candidates = [
        ("http://localhost:9200", None),
        ("https://localhost:9200", None),
        ("https://localhost:9200", HTTPBasicAuth("sigmahq", "sigmahq")),
    ]
    for url, creds in candidates:
        try:
            response = requests.get(url, timeout=10, verify=False, auth=creds)
        except requests.exceptions.ConnectionError:
            continue
        if response.status_code == 200:
            es_url, es_creds = url, creds
            return True
    return False


def es_request(method: str, path: str, **kwargs) -> requests.Response:
    return requests.request(
        method, f"{es_url}/{path}", timeout=120, verify=False, auth=es_creds, **kwargs
    )


# Documents indexed into all field types. The id is the position in this list.
DOCUMENTS = [
    "Microsoft-Windows-Sysmon/Operational",  # 0
    "Microsoft-Windows-SomeThingElse/Operational",  # 1
    "value with spaces",  # 2
    "other value with spaces",  # 3
    "C:\\Windows\\System32\\cmd.exe",  # 4
    "C:\\Windows\\SysWOW64\\cmd.exe /c whoami",  # 5
    "valueA",  # 6
    "valueB",  # 7
    "C:\\Temp\\",  # 8
    'quote "inside" value',  # 9
    "literal*star",  # 10
    "literalXstar",  # 11
]

FIELDS = {
    "keyword": "keywordField",
    "wildcard": "wildcardField",
    "text": "textField",
}

PIPELINE = ProcessingPipeline.from_yaml(
    "\n".join(
        [
            "name: Elasticsearch field types",
            "priority: 100",
            "transformations:",
        ]
        + [
            line
            for elastic_type, field in FIELDS.items()
            for line in (
                f"  - type: set_elastic_type",
                f"    elastic_type: {elastic_type}",
                f"    field_name_conditions:",
                f"      - type: include_fields",
                f"        fields: [{field}]",
            )
        ]
    )
)

# Detection item (field and modifiers, value) -> matched documents for keyword (and wildcard)
# fields and text fields. Queries for text fields match terms and phrases, they can therefore also
# match values that contain further terms before or after the searched value.
CASES = [
    # plain values
    ("", "Microsoft-Windows-Sysmon/Operational", [0], [0]),
    ("", "valueA", [6], [6]),
    # whitespace
    ("", "value with spaces", [2], [2, 3]),
    ("|contains", "with spaces", [2, 3], [2, 3]),
    ("|startswith", "value with", [2], [2, 3]),
    ("|endswith", "with spaces", [2, 3], [2, 3]),
    # backslashes
    ("", "C:\\Windows\\System32\\cmd.exe", [4], [4]),
    ("", "C:\\Temp\\", [8], [8]),
    ("|endswith", "\\cmd.exe", [4], [4, 5]),
    ("|contains", "\\System32\\", [4], [4]),
    ("|startswith", "C:\\Windows\\", [4, 5], [4, 5]),
    ("|contains", "\\cmd.exe /c", [5], [5]),
    # wildcards
    ("", "C:\\Windows\\\\*\\cmd.exe", [4], [4, 5]),
    ("", "value?", [6, 7], [6, 7]),
    ("", "val*A", [6], [6]),
    ("|startswith", "value", [2, 6, 7], [2, 3, 6, 7, 9]),
    ("|contains", "md.ex", [4, 5], [4, 5]),
    ("", "*with*spaces", [2, 3], [2, 3]),
    # escaped wildcard and quotes
    ("", "literal\\*star", [10], [10]),
    ("", 'quote "inside" value', [9], [9]),
    # value lists
    ("", ["valueA", "value with spaces"], [2, 6], [2, 3, 6]),
    ("|contains", ["\\System32\\", "whoami"], [4, 5], [4, 5]),
]


@pytest.fixture(scope="module", name="es_index")
def fixture_es_index():
    es_request("DELETE", INDEX)
    response = es_request(
        "PUT",
        INDEX,
        json={
            "mappings": {
                "properties": {field: {"type": t} for t, field in FIELDS.items()}
            }
        },
    )
    assert response.ok, response.text
    for doc_id, value in enumerate(DOCUMENTS):
        response = es_request(
            "PUT",
            f"{INDEX}/_doc/{doc_id}",
            json={field: value for field in FIELDS.values()},
        )
        assert response.ok, response.text
    es_request("POST", f"{INDEX}/_refresh")
    time.sleep(1)
    yield
    es_request("DELETE", INDEX)


def convert(field: str, value) -> dict:
    rule = SigmaCollection.from_yaml(f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    {field}: {json.dumps(value)}
                condition: sel
        """)
    return LuceneBackend(PIPELINE).convert(rule, output_format="dsl_lucene")[0]


def search(query: dict) -> list:
    response = es_request("POST", f"{INDEX}/_search", json={**query, "size": 100})
    assert response.ok, response.text
    return sorted(int(hit["_id"]) for hit in response.json()["hits"]["hits"])


@pytest.mark.skipif(es_available() is False, reason="ES not available")
@pytest.mark.parametrize("elastic_type", list(FIELDS))
@pytest.mark.parametrize(
    "modifiers,value,exact_hits,text_hits",
    CASES,
    ids=[f"{m or '|eq'}:{v}" for m, v, _, _ in CASES],
)
def test_connect_lucene_field_types(
    es_index, elastic_type, modifiers, value, exact_hits, text_hits
):
    query = convert(FIELDS[elastic_type] + modifiers, value)
    expected = text_hits if elastic_type == "text" else exact_hits
    assert search(query) == expected, query["query"]["bool"]["must"][0]


@pytest.mark.skipif(es_available() is False, reason="ES not available")
def test_connect_lucene_text_field_without_type_matches_other_values(es_index):
    """Issue #128: without set_elastic_type, the plain value matches other values of a text field."""
    rule = SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    textField: Microsoft-Windows-Sysmon/Operational
                condition: sel
        """)
    untyped = LuceneBackend().convert(rule, output_format="dsl_lucene")[0]
    assert search(untyped) == [0, 1, 4, 5]
    typed = LuceneBackend(PIPELINE).convert(rule, output_format="dsl_lucene")[0]
    assert search(typed) == [0]
