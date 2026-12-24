"""ElastAlert accepts only a string as index, also for correlation rules."""

import pytest
import yaml
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline

from sigma.backends.elasticsearch.elasticsearch_elastalert import ElastalertBackend


@pytest.mark.parametrize(
    "index,expected",
    [
        ("logs-test", "logs-test"),
        (["logs-test"], "logs-test"),
        (["logs-test2-*", "logs-test1-*"], "logs-test1-*,logs-test2-*"),
        (["logs-test", "*"], "*"),
        (None, "*"),
        # An exclusion applies only to the targets before it
        (["test*", "-test3"], "test*,-test3"),
        (["*", "-test3"], "*,-test3"),
        (["test*", "-test3", "test*"], "test*,-test3,test*"),
        ("test*,-test3", "test*,-test3"),
    ],
)
@pytest.mark.parametrize("condition", ["selection1", ["selection1", "selection2"]])
def test_elastalert_correlation_index(index, expected, condition):
    pipeline = ProcessingPipeline.from_dict(
        {
            "name": "test",
            "priority": 30,
            "transformations": [
                {"id": "index", "type": "set_state", "key": "index", "val": index}
            ],
        }
    )
    rules = SigmaCollection.from_dicts(
        [
            {
                "title": "Base rule",
                "name": "base_rule",
                "status": "test",
                "logsource": {"category": "test"},
                "detection": {
                    "selection1": {"fieldA": "value1"},
                    "selection2": {"fieldA": "value2"},
                    "condition": condition,
                },
            },
            {
                "title": "Correlation",
                "status": "test",
                "correlation": {
                    "type": "event_count",
                    "rules": ["base_rule"],
                    "group-by": ["fieldB"],
                    "timespan": "15m",
                    "condition": {"gte": 10},
                },
            },
        ]
    )

    output = ElastalertBackend(pipeline).convert(rules)
    assert [yaml.safe_load(rule)["index"] for rule in output] == [expected]


@pytest.mark.parametrize(
    "indices,expected",
    [
        ([["test*", "-test3"], "test3"], "test*,-test3,test3"),
        (["test3", ["test*", "-test3"]], "test*,-test3,test3"),
        ([["test*", "-test3"], "*"], "*"),
        ([["b*", "-b1"], ["a*", "-a1"], ["b*", "-b1"]], "b*,-b1,a*,-a1"),
    ],
)
def test_elastalert_index_of_rules_with_different_exclusions(indices, expected):
    assert ElastalertBackend().preprocess_indices(indices) == expected


def test_elastalert_plain_rule_index_exclusion():
    pipeline = ProcessingPipeline.from_dict(
        {
            "name": "test",
            "priority": 30,
            "transformations": [
                {
                    "id": "index",
                    "type": "set_state",
                    "key": "index",
                    "val": ["test*", "-test3"],
                }
            ],
        }
    )
    rule = {
        "title": "Plain rule",
        "status": "test",
        "logsource": {"category": "test"},
        "detection": {"selection": {"fieldA": "value1"}, "condition": "selection"},
    }

    output = ElastalertBackend(pipeline).convert(SigmaCollection.from_dicts([rule]))
    assert yaml.safe_load(output[0])["index"] == "test*,-test3"
