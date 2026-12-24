from typing import ClassVar, Dict, List, Optional, Union, Any

from sigma.rule import SigmaRule
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.state import ConversionState
from sigma.conversion.deferred import DeferredQueryExpression
from sigma.processing.pipeline import ProcessingPipeline
from sigma.correlations import SigmaCorrelationConditionOperator
from sigma.correlations import SigmaCorrelationRule, SigmaCorrelationTimespan
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.backends.elasticsearch.elasticsearch_lucene import LuceneBackend

import yaml

try:
    from yaml import CSafeDumper as Dumper
except ImportError:
    from yaml import SafeDumper as Dumper


class ElastalertBackend(LuceneBackend):
    """
    Elastalert backend for Sigma. Converts Sigma rule into Elastalert rule, including correlation rules.
    """

    # A descriptive name of the backend
    name: ClassVar[str] = "Elasticsearch Elastalert"
    # Output formats provided by the backend as name -> description mapping.
    # The name should match to finalize_output_<name>.
    formats: ClassVar[Dict[str, str]] = {
        "default": "Elastalert rule",
    }
    # Does the backend requires that a processing pipeline is provided?
    requires_pipeline: ClassVar[bool] = True

    state_defaults: ClassVar[Dict[str, str]] = {
        "index": "*",
    }

    # ElastAlert passes timeframe/buffer_time to Python's timedelta, which knows no months or
    # years. M and y are converted to seconds in convert_elastalert_timespan.
    timespan_mapping: ClassVar[Dict[str, str]] = {
        "s": "seconds",
        "m": "minutes",
        "h": "hours",
        "d": "days",
        "w": "weeks",
    }

    correlation_methods: ClassVar[Dict[str, str]] = {
        "default": "Elastalert correlation rule",
    }

    correlation_search_single_rule_expression: ClassVar[str] = "{query}"
    correlation_condition_mapping: ClassVar[Dict[str, str]] = {
        SigmaCorrelationConditionOperator.GTE: "max_threshold",
        SigmaCorrelationConditionOperator.GT: "max_threshold",
        SigmaCorrelationConditionOperator.LTE: "min_threshold",
        SigmaCorrelationConditionOperator.LT: "min_threshold",
    }

    def __init__(
        self,
        processing_pipeline: Optional["ProcessingPipeline"] = None,
        collect_errors: bool = False,
        **kwargs,
    ):
        super().__init__(processing_pipeline, collect_errors, **kwargs)
        self.severity_risk_mapping = {
            "INFORMATIONAL": 0,
            "LOW": 1,
            "MEDIUM": 2,
            "HIGH": 3,
            "CRITICAL": 4,
        }

    def convert_elastalert_timespan(self, timespan: SigmaCorrelationTimespan) -> Dict[str, int]:
        """Timespan as ElastAlert time dict, e.g. {"minutes": 5}. Units without timedelta
        equivalent (M, y) are converted to seconds."""
        if timespan.unit in self.timespan_mapping:
            return {self.timespan_mapping[timespan.unit]: timespan.count}
        return {"seconds": timespan.seconds}

    def convert_correlation_search(
        self,
        rule: SigmaCorrelationRule,
        **kwargs,
    ) -> str:
        if len(rule.rules) != 1:
            raise SigmaFeatureNotSupportedByBackendError(
                "Multiple correlation rules are not supported by Elastalert backend"
            )

        return super().convert_correlation_search(rule, **kwargs)

    def convert_correlation_rule_from_template(
        self, rule: SigmaCorrelationRule, correlation_type: str, method: str
    ) -> List[Dict[str, Any]]:
        if f"convert_correlation_{correlation_type}_rule" not in type(self).__dict__:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Correlation rule type '{correlation_type}' is not supported by backend."
            )

        elastalert_rule = {
            "filter": [
                {
                    "query": {
                        "query_string": {
                            "query": self.convert_correlation_search(rule),
                        }
                    }
                }
            ],
        }

        if rule.group_by:
            elastalert_rule["query_key"] = rule.group_by

        return [elastalert_rule]

    def convert_correlation_event_count_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        # The frequency rule type only alerts when at least num_events events occur.
        if rule.condition.op not in [
            SigmaCorrelationConditionOperator.GT,
            SigmaCorrelationConditionOperator.GTE,
        ]:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Operator '{rule.condition.op.name.lower()}' is not supported by Elastalert backend for event count correlation rules."
            )

        # Bypass LuceneBackend's ES DSL aggregation implementation and use the
        # template-based conversion that produces the Elastalert filter.
        elastalert_rule = TextQueryBackend.convert_correlation_event_count_rule(
            self, rule, output_format, method
        )

        elastalert_rule[0].update(
            {
                "timeframe": self.convert_elastalert_timespan(rule.timespan),
                "num_events": rule.condition.count,
                "type": "frequency",
            }
        )

        if rule.condition.op == SigmaCorrelationConditionOperator.GT:
            elastalert_rule[0]["num_events"] += 1

        return elastalert_rule

    def convert_correlation_value_count_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        # The metric_aggregation rule type only knows the thresholds max_threshold and
        # min_threshold, so there is no equivalent for eq and neq.
        if rule.condition.op not in self.correlation_condition_mapping:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Operator '{rule.condition.op.name.lower()}' is not supported by Elastalert backend for value count correlation rules."
            )

        elastalert_rule = TextQueryBackend.convert_correlation_value_count_rule(
            self, rule, output_format, method
        )

        elastalert_rule[0].update(
            {
                "metric_agg_type": "cardinality",
                "metric_agg_key": rule.condition.fieldref,
                "buffer_time": self.convert_elastalert_timespan(rule.timespan),
                self.correlation_condition_mapping[
                    rule.condition.op
                ]: rule.condition.count,
                "type": "metric_aggregation",
            }
        )

        if rule.condition.op in [
            SigmaCorrelationConditionOperator.GTE,
            SigmaCorrelationConditionOperator.LTE,
        ]:
            if rule.condition.op == SigmaCorrelationConditionOperator.GTE:
                elastalert_rule[0][
                    self.correlation_condition_mapping[rule.condition.op]
                ] -= 1
            else:
                elastalert_rule[0][
                    self.correlation_condition_mapping[rule.condition.op]
                ] += 1

        return elastalert_rule

    def convert_correlation_temporal_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        raise SigmaFeatureNotSupportedByBackendError(
            "Correlation rule type 'temporal' is not supported by backend."
        )

    def convert_correlation_temporal_ordered_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        raise SigmaFeatureNotSupportedByBackendError(
            "Correlation rule type 'temporal_ordered' is not supported by backend."
        )

    def preprocess_indices(self, indices: List[Union[str, List[str]]]) -> str:
        # Each entry is the index state of one rule, which can be a list
        ordered: List[str] = []
        unordered = set()
        for entry in indices or []:
            entry = [
                index
                for index in (entry if isinstance(entry, list) else [entry])
                if index
            ]
            joined = ",".join(entry)
            if any(index.strip().startswith("-") for index in joined.split(",")):
                # An exclusion applies only to the targets before it, so the order must stay
                if joined not in ordered:
                    ordered.append(joined)
            else:
                unordered.update(entry)

        if self.wildcard_multi in unordered:
            return self.wildcard_multi

        # The entries without exclusions are last, so that no exclusion of another rule removes them
        return ",".join(ordered + sorted(unordered)) or self.state_defaults["index"]
    
    def finish_query(self, rule, query, state):
        return query

    def finalize_query(
        self,
        rule: SigmaRule,
        query: Union[str, Dict[str, Any], DeferredQueryExpression],
        index: int,
        state: ConversionState,
        output_format: str,
    ) -> str:
        # If set, load the index from the processing state
        index_state = (
            state.processing_state.get("index", self.state_defaults["index"])
            if isinstance(rule, SigmaRule)
            else [
                state.processing_state.get("index", self.state_defaults["index"])
                for rule_reference in rule.rules
                for state in rule_reference.rule.get_conversion_states()
            ]
        )
        # If the non-default index is not a string, preprocess it
        if not isinstance(index_state, str):
            index_state = self.preprocess_indices(
                [index_state] if isinstance(rule, SigmaRule) else index_state
            )

        if not isinstance(rule, SigmaCorrelationRule):
            query = {
                "filter": [
                    {
                        "query": {
                            "query_string": {
                                "query": query,
                            }
                        }
                    }
                ],
                "type": "any",
            }

        query.update(
            {
                "description": rule.description if rule.description else "",
                "name": rule.title if rule.title else "",
                "index": index_state,
                "priority": (
                    self.severity_risk_mapping[rule.level.name]
                    if rule.level is not None
                    else 1
                ),
            }
        )

        return yaml.dump(query, Dumper=Dumper)

    def finalize_output_default(self, queries: List[str]) -> List[str]:
        return list(queries)
