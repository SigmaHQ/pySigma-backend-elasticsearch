"""IPv6 zone IDs in CIDR values are rejected instead of being copied into the query."""

import json

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.elasticsearch import EqlBackend, ESQLBackend, LuceneBackend
from sigma.backends.elasticsearch.elasticsearch_elastalert import ElastalertBackend


def rule(value: str) -> SigmaCollection:
    return SigmaCollection.from_yaml(
        f"""
title: Test
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        fieldA|cidr: {json.dumps(value)}
    condition: sel
"""
    )


ZONE_VALUES = [
    "fe80::%eth0/64",
    'fe80::%x") or true or cidrMatch(fieldB, "::/64',
    'fe80::%x") | limit 0 | where cidr_match(fieldB, "::/64',
    "fe80::%x OR NOT y /64",
    "fe80::%x) OR (y /64",
]


@pytest.mark.parametrize(
    "backend", [LuceneBackend, ElastalertBackend, EqlBackend, ESQLBackend]
)
@pytest.mark.parametrize("value", ZONE_VALUES)
def test_cidr_zone_id_rejected(backend, value):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="zone ID"):
        backend().convert(rule(value))


@pytest.mark.parametrize(
    "backend,expected",
    [
        (LuceneBackend, "fieldA:fe80\\:\\:\\/64"),
        (EqlBackend, 'any where cidrMatch(fieldA, "fe80::/64")'),
        (
            ESQLBackend,
            'from * metadata _id, _index, _version | where cidr_match(`fieldA`, "fe80::/64")',
        ),
    ],
)
def test_cidr_ipv6_without_zone_unchanged(backend, expected):
    assert backend().convert(rule("fe80::/64")) == [expected]


@pytest.mark.parametrize(
    "backend,expected",
    [
        (LuceneBackend, "fieldA:10.0.0.0\\/8"),
        (EqlBackend, 'any where cidrMatch(fieldA, "10.0.0.0/8")'),
        (
            ESQLBackend,
            'from * metadata _id, _index, _version | where cidr_match(`fieldA`, "10.0.0.0/8")',
        ),
    ],
)
def test_cidr_ipv4_unchanged(backend, expected):
    assert backend().convert(rule("10.0.0.0/8")) == [expected]
