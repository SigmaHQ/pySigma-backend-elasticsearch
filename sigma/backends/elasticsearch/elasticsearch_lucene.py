import re
import json
from typing import Iterable, ClassVar, Dict, List, Optional, Pattern, Tuple, Union, Any

from sigma.conversion.state import ConversionState
from sigma.rule import SigmaRule, SigmaRuleTag
from sigma.correlations import SigmaCorrelationRule, SigmaCorrelationConditionOperator
from sigma.conversion.base import TextQueryBackend
from sigma.backends.elasticsearch.lucene_regex import LuceneRegexMixin
from sigma.conversion.deferred import DeferredQueryExpression
from sigma.conditions import (
    ConditionItem,
    ConditionAND,
    ConditionOR,
    ConditionNOT,
    ConditionFieldEqualsValueExpression,
    ConditionValueExpression,
)
from sigma.types import (
    SpecialChars,
    SigmaCompareExpression,
    SigmaExists,
    SigmaNull,
    SigmaFieldReference,
    SigmaString,
)
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.elasticsearch.transformations import (
    ELASTIC_ANALYZED_TYPES,
    get_elastic_field_type,
)
import sigma


class LuceneBackend(LuceneRegexMixin, TextQueryBackend):
    """
    Elasticsearch query string backend. Generates query strings described here in the
    Elasticsearch documentation:

    https://www.elastic.co/guide/en/elasticsearch/reference/current/query-dsl-query-string-query.html#query-string-syntax
    """

    # A descriptive name of the backend
    name: ClassVar[str] = "Elasticsearch Lucene"
    # Output formats provided by the backend as name -> description mapping.
    # The name should match to finalize_output_<name>.
    formats: ClassVar[Dict[str, str]] = {
        "default": "Plain Elasticsearch Lucene queries",
        "kibana_ndjson": "Kibana NDJSON import file with Lucene queries",
        "dsl_lucene": "Elasticsearch query DSL with embedded Lucene queries",
        "siem_rule": "Elasticsearch query DSL as SIEM Rules in JSON Format",
        "siem_rule_ndjson": "Elasticsearch query DSL as SIEM Rules in NDJSON Format",
    }
    # Does the backend requires that a processing pipeline is provided?
    requires_pipeline: ClassVar[bool] = True

    # Operator precedence: tuple of Condition{AND,OR,NOT} in order of precedence.
    # The backend generates grouping if required
    precedence: ClassVar[Tuple[ConditionItem, ConditionItem, ConditionItem]] = (
        ConditionNOT,
        ConditionOR,
        ConditionAND,
    )
    # Expression for precedence override grouping as format string with {expr} placeholder
    group_expression: ClassVar[str] = "({expr})"
    parenthesize: bool = True

    # Generated query tokens
    token_separator: str = " "  # separator inserted between all boolean operators
    or_token: ClassVar[str] = "OR"
    and_token: ClassVar[str] = "AND"
    not_token: ClassVar[str] = "NOT"
    # Token inserted between field and value (without separator)
    eq_token: ClassVar[str] = ":"
    # Terms that the query_string parser reads as boolean operators
    operator_words: ClassVar[Tuple[str, ...]] = ("AND", "OR", "NOT")

    # String output
    # Fields
    # No quoting of field names
    # Escaping
    # Character to escape particular parts defined in field_escape_pattern.
    field_escape: ClassVar[str] = "\\"
    # All matches of this pattern are prepended with the string contained in field_escape:
    # whitespace and every query_string reserved character, so a field name stays one term.
    # '+' and '-' are only special at the start of a term, so they are escaped only there.
    field_escape_pattern: ClassVar[Pattern] = re.compile(
        r'^[+\-]|[\s*=&|!(){}\[\]<>^"~?:\\/]'
    )

    # Values
    # string quoting character (added as escaping character)
    str_quote: ClassVar[str] = '"'
    str_quote_pattern: ClassVar[Pattern] = re.compile(r"^$")
    str_quote_pattern_negation: ClassVar[bool] = False
    # Escaping character for special characrers inside string
    escape_char: ClassVar[str] = "\\"
    # Character used as multi-character wildcard
    wildcard_multi: ClassVar[str] = "*"
    # Character used as single-character wildcard
    wildcard_single: ClassVar[str] = "?"
    # Characters that the query_string parser treats as whitespace between terms
    query_string_whitespace: ClassVar[str] = " \t\n\r\u3000"
    # Characters quoted in addition to wildcards and string quote
    add_escaped: ClassVar[str] = '+-=&|!(){}[]<>^"~*?:\\/' + query_string_whitespace
    bool_values: ClassVar[Dict[bool, str]] = (
        {  # Values to which boolean values are mapped.
            True: "true",
            False: "false",
        }
    )

    # Regular expressions
    # Regular expression query as format string with placeholders {field} and {regex}
    re_expression: ClassVar[str] = "{field}:/{regex}/"
    # Character used for escaping in regular expressions
    re_escape_char: ClassVar[str] = "\\"
    re_escape: ClassVar[Tuple[str]] = ("/",)
    # Don't escape the escape char
    re_escape_escape_char: ClassVar[bool] = False

    # cidr expressions
    # CIDR expression query as format string with placeholders {field} = {value}
    cidr_expression: ClassVar[str] = "{field}:{network}\\/{prefixlen}"

    # Numeric comparison operators
    # Compare operation query as format string with placeholders {field}, {operator} and {value}
    compare_op_expression: ClassVar[str] = "{field}:{operator}{value}"
    # Mapping between CompareOperators elements and strings used as replacement
    # for {operator} in compare_op_expression
    compare_operators: ClassVar[Dict[SigmaCompareExpression.CompareOperators, str]] = {
        SigmaCompareExpression.CompareOperators.LT: "<",
        SigmaCompareExpression.CompareOperators.LTE: "<=",
        SigmaCompareExpression.CompareOperators.GT: ">",
        SigmaCompareExpression.CompareOperators.GTE: ">=",
    }

    # Null/None expressions
    # Expression for field has null value as format string with {field} placeholder for field name
    field_null_expression: ClassVar[str] = "NOT _exists_:{field}"

    # Field value in list, e.g. "field in (value list)" or "field containsall (value list)"
    # Convert OR as in-expression
    convert_or_as_in: ClassVar[bool] = True
    # Convert AND as in-expression
    convert_and_as_in: ClassVar[bool] = False
    # Values in list can contain wildcards. If set to False (default)
    # only plain values are converted into in-expressions.
    in_expressions_allow_wildcards: ClassVar[bool] = True
    # Expression for field in list of values as format string with
    # placeholders {field}, {op} and {list}
    field_in_list_expression: ClassVar[str] = "{field}{op}({list})"
    # Operator used to convert OR into in-expressions. Must be set if convert_or_as_in is set
    or_in_operator: ClassVar[str] = ":"
    # List element separator
    list_separator: ClassVar[str] = " OR "

    # Check if a field exists in the log not the value
    field_exists_expression: ClassVar[str] = "_exists_:{field}"
    field_not_exists_expression: ClassVar[str] = "NOT _exists_:{field}"

    # Value not bound to a field
    # Expression for string value not bound to a field as format string with placeholder {value}
    unbound_value_str_expression: ClassVar[str] = "*{value}*"
    # Expression for number value not bound to a field as format string with placeholder {value}
    unbound_value_num_expression: ClassVar[str] = "{value}"

    # Correlation support: event_count and value_count via ES aggregations.
    # Temporal and temporal_ordered are NOT supported (require EQL sequences).
    correlation_methods: ClassVar[Dict[str, str]] = {
        "default": "ES DSL aggregation queries for correlation rules",
    }
    default_correlation_method: ClassVar[str] = "default"

    # Required by base class for the search phase of correlation conversion.
    correlation_search_single_rule_expression: ClassVar[str] = "{query}"
    correlation_search_multi_rule_expression: ClassVar[str] = "{queries}"
    correlation_search_multi_rule_query_expression: ClassVar[str] = "{query}"
    correlation_search_multi_rule_query_expression_joiner: ClassVar[str] = " OR "

    # Group-by templates used by the base class helpers.
    groupby_expression: ClassVar[Dict[str, str]] = {"default": "{fields}"}
    groupby_field_expression: ClassVar[Dict[str, str]] = {"default": "{field}"}
    groupby_field_expression_joiner: ClassVar[Dict[str, str]] = {"default": ","}
    groupby_expression_nofield: ClassVar[Dict[str, str]] = {"default": ""}

    # Map Sigma condition operators to ES bucket_selector script operators.
    _condition_op_to_script: ClassVar[Dict] = {
        SigmaCorrelationConditionOperator.LT: "<",
        SigmaCorrelationConditionOperator.LTE: "<=",
        SigmaCorrelationConditionOperator.GT: ">",
        SigmaCorrelationConditionOperator.GTE: ">=",
        SigmaCorrelationConditionOperator.EQ: "==",
        SigmaCorrelationConditionOperator.NEQ: "!=",
    }

    def __init__(
        self,
        processing_pipeline: Optional[
            "sigma.processing.pipeline.ProcessingPipeline"
        ] = None,
        collect_errors: bool = False,
        index_names: List = [
            "apm-*-transaction*",
            "auditbeat-*",
            "endgame-*",
            "filebeat-*",
            "logs-*",
            "packetbeat-*",
            "traces-apm*",
            "winlogbeat-*",
            "-*elastic-cloud-logs-*",
        ],
        schedule_interval: int = 5,
        schedule_interval_unit: str = "m",
        loopback_time: int = 1,
        loopback_unit: str = "m",
        **kwargs,
    ):
        super().__init__(processing_pipeline, collect_errors, **kwargs)
        self.index_names = index_names or [
            "apm-*-transaction*",
            "auditbeat-*",
            "endgame-*",
            "filebeat-*",
            "logs-*",
            "packetbeat-*",
            "traces-apm*",
            "winlogbeat-*",
            "-*elastic-cloud-logs-*",
        ]
        self.schedule_interval = schedule_interval or 5
        self.schedule_interval_unit = schedule_interval_unit or "m"
        self.loopback_time = loopback_time
        self.loopback_unit = loopback_unit or "m"
        self.severity_risk_mapping = {
            "INFORMATIONAL": 1,
            "LOW": 21,
            "MEDIUM": 47,
            "HIGH": 73,
            "CRITICAL": 99,
        }

    @staticmethod
    def _is_field_null_condition(cond: ConditionItem) -> bool:
        return isinstance(cond, ConditionFieldEqualsValueExpression) and isinstance(
            cond.value, SigmaNull
        )

    @staticmethod
    def _is_field_not_exists_condition(cond: ConditionItem) -> bool:
        return (
            isinstance(cond, ConditionFieldEqualsValueExpression)
            and isinstance(cond.value, SigmaExists)
            and not cond.value.exists
        )

    @staticmethod
    def _is_negated_field_condition(cond: ConditionItem) -> bool:
        """Field conditions that are converted into "NOT _exists_:field"."""
        return LuceneBackend._is_field_null_condition(
            cond
        ) or LuceneBackend._is_field_not_exists_condition(cond)

    def convert_condition_field_eq_field(
        self, cond: SigmaFieldReference, state: ConversionState
    ) -> Any:
        raise SigmaFeatureNotSupportedByBackendError(
            "ES Lucene backend can't handle field references."
        )

    def convert_condition_not(
        self, cond: ConditionNOT, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """
        When negating a null or not-exists check on a field, convert
        "NOT NOT _exists_:field" to "_exists_:field".
        """
        if LuceneBackend._is_negated_field_condition(cond.args[0]):
            return self.field_exists_expression.format(
                field=self.escape_and_quote_field(cond.args[0].field)
            )

        return super().convert_condition_not(cond, state)

    def convert_condition_field_eq_val_cidr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        if getattr(cond.value.network.network_address, "scope_id", None) is not None:
            # An IPv6 zone ID ("fe80::1%eth0") is free text that would end up in the query.
            raise SigmaFeatureNotSupportedByBackendError(
                "CIDR values with an IPv6 zone ID are not supported by the Lucene backend.",
                source=cond.source,
            )
        # pySigma fills cidr_expression with the raw field name, so the field is escaped here
        # like in every other expression. The colons of an IPv6 network are escaped.
        network = cond.value.network
        return self.cidr_expression.format(
            field=self.escape_and_quote_field(cond.field),
            network=str(network.network_address).replace(":", r"\:"),
            prefixlen=network.prefixlen,
        )

    def convert_condition_field_eq_expansion(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """
        Convert each value of the expansion with the field from the containing condition and OR-link
        all converted subconditions.
        """
        or_cond = ConditionOR(
            [
                ConditionFieldEqualsValueExpression(cond.field, value)
                for value in cond.value.values
            ],
            cond.source,
        )
        if self.decide_convert_condition_as_in_expression(or_cond, state):
            return self.convert_condition_as_in_expression(or_cond, state)
        else:
            return self.convert_condition_or(or_cond, state)

    def compare_precedence(self, outer: ConditionItem, inner: ConditionItem) -> bool:
        """Override precedence check for null and not-exists field conditions."""
        if isinstance(inner, ConditionNOT) and self._is_negated_field_condition(
            inner.args[0]
        ):
            # inner will turn into "_exists_:field", no parentheses needed
            return True

        if self._is_negated_field_condition(inner):
            # inner will turn into "NOT _exists_:field", force parentheses
            return False

        return super().compare_precedence(outer, inner)

    def convert_value_str(self, s: SigmaString, state: ConversionState) -> str:
        # Phrase-quote multi-word plain values so the query_string parser treats
        # them as phrase queries rather than splitting on whitespace.
        # Plain values with a leading < or > are phrase-quoted too: the query_string parser
        # turns field:\<5 into a range query even when the bracket is escaped.
        if not s.contains_special() and (
            " " in str(s) or str(s).startswith(("<", ">"))
        ):
            converted = s.convert(
                self.escape_char,
                self.wildcard_multi,
                self.wildcard_single,
                self.str_quote
                + "".join(
                    c for c in self.add_escaped if c not in self.query_string_whitespace
                ),
                self.filter_chars,
            )
            return self.str_quote + converted + self.str_quote
        return self.escape_operator_word(super().convert_value_str(s, state))

    def escape_operator_word(self, term: str) -> str:
        """
        A term that is exactly AND, OR or NOT is parsed as boolean operator by query_string. The
        first character is escaped so it stays a term.
        """
        if term in self.operator_words:
            return self.escape_char + term
        return term

    def escape_and_quote_field(self, field_name: str) -> str:
        return self.escape_operator_word(super().escape_and_quote_field(field_name))

    def _convert_number(self, value: Any) -> str:
        """
        A leading "-" is the query_string NOT operator: f:-5 is a parse error, f:(-5 OR 3) and the
        keyword -5 negate the term. Negative numbers get an escaped minus sign.
        """
        converted = str(value)
        if converted.startswith("-"):
            return self.escape_char + converted
        return converted

    def convert_condition_field_eq_val_num(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        return (
            self.escape_and_quote_field(cond.field)
            + self.eq_token
            + self._convert_number(cond.value)
        )

    def convert_condition_val_num(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        return self.unbound_value_num_expression.format(
            value=self._convert_number(cond.value)
        )

    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        # Unbound keyword searches wrap the value in wildcards (*{value}*).
        # Phrase-quoting would produce *"..."* which is invalid Lucene syntax,
        # so use TextQueryBackend's convert_value_str (space-escaping, no phrase quote).
        converted = TextQueryBackend.convert_value_str(self, cond.value, state)
        return self.unbound_value_str_expression.format(
            value=converted,
            regex=self.convert_value_re(cond.value.to_regex(self.add_escaped_re), state),
        )

    # ------------------------------------------------------------------
    # Analyzed (text) fields, declared with the set_elastic_type transformation
    # ------------------------------------------------------------------

    # A literal part of a value with wildcards that an analyzer keeps as one term, so that it can
    # be used in a wildcard query (e.g. "cmd.exe" in "*cmd.exe*").
    analyzed_term_pattern: ClassVar[Pattern] = re.compile(r"[\w.]*\w[\w.]*")

    def _is_analyzed_field(self, field: Optional[str], state: ConversionState) -> bool:
        return get_elastic_field_type(field, state) in ELASTIC_ANALYZED_TYPES

    def convert_value_str_analyzed(self, s: SigmaString, state: ConversionState) -> str:
        """
        Convert a string value for a field of an analyzed type (text, match_only_text).

        The value of such a field is split into terms at index time, so a value matches the
        terms in the order of the value with a phrase query. Literal parts of a value with
        wildcards that are a single term are matched with wildcard queries, all other literal
        parts with phrase queries; all parts must match. This approximates the Sigma semantics,
        e.g. a phrase also matches if the field contains further terms before or after it.
        """
        if not all(isinstance(part, (str, SpecialChars)) for part in s.s):
            return super().convert_value_str(s, state)

        if not s.contains_special():
            return self._phrase("".join(s.s))

        # Split the value at multi-character wildcards, which can span several terms.
        segments: List[List[Union[str, SpecialChars]]] = [[]]
        for part in s.s:
            if part == SpecialChars.WILDCARD_MULTI:
                segments.append([])
            else:
                segments[-1].append(part)

        queries: List[str] = []
        last = len(segments) - 1
        for i, segment in enumerate(segments):
            literals = [part for part in segment if isinstance(part, str)]
            if not literals:  # empty or only single-character wildcards
                continue
            if all(self.analyzed_term_pattern.fullmatch(part) for part in literals):
                # a single term: wildcard query with the wildcards around and inside it
                queries.append(
                    (self.wildcard_multi if i > 0 else "")
                    + "".join(
                        part if isinstance(part, str) else self.wildcard_single
                        for part in segment
                    )
                    + (self.wildcard_multi if i < last else "")
                )
            else:
                # several terms: phrase query, parts without any term would match nothing
                queries.extend(self._phrase(part) for part in literals if re.search(r"\w", part))

        if not queries:  # only wildcards and separators: any value
            return self.wildcard_multi
        if len(queries) == 1:
            return queries[0]
        return self.group_expression.format(
            expr=(self.token_separator + self.and_token + self.token_separator).join(queries)
        )

    def _phrase(self, value: str) -> str:
        """Phrase query: only the quote and the escape character are special inside quotes."""
        escaped = value.replace(self.escape_char, self.escape_char * 2).replace(
            self.str_quote, self.escape_char + self.str_quote
        )
        return self.str_quote + escaped + self.str_quote

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        if self._is_analyzed_field(cond.field, state):
            return self.eq_expression.format(
                field=self.escape_and_quote_field(cond.field),
                value=self.convert_value_str_analyzed(cond.value, state),
                backend=self,
            )
        return super().convert_condition_field_eq_val_str(cond, state)

    def convert_condition_as_in_expression(
        self, cond: Union[ConditionOR, ConditionAND], state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        field = cond.args[0].field
        if self._is_analyzed_field(field, state):
            return self.field_in_list_expression.format(
                field=self.escape_and_quote_field(field),
                op=self.or_in_operator,
                list=self.list_separator.join(
                    (
                        self.convert_value_str_analyzed(arg.value, state)
                        if isinstance(arg.value, SigmaString)
                        else self._convert_number(arg.value)
                    )
                    for arg in cond.args
                ),
            )
        # Same as TextQueryBackend, but numbers in the list are converted with _convert_number.
        if {arg.field for arg in cond.args} != {field}:
            raise ValueError("Field in list expression requires all fields to be the same")
        return self.field_in_list_expression.format(
            field=self.escape_and_quote_field(field),
            op=(
                self.or_in_operator
                if isinstance(cond, ConditionOR)
                else self.and_in_operator
            ),
            list=self.list_separator.join(
                (
                    self.convert_value_str(arg.value, state)
                    if isinstance(arg.value, SigmaString)
                    else self._convert_number(arg.value)
                )
                for arg in cond.args
            ),
        )

    # ------------------------------------------------------------------
    # Correlation rule conversion: event_count and value_count
    # ------------------------------------------------------------------

    def _build_correlation_query(
        self,
        rule: "SigmaCorrelationRule",
        aggs_body: Dict,
    ) -> List[Dict]:
        """Build a complete ES _search body for a correlation rule.

        The base Lucene query is extracted from the referenced rules,
        wrapped in a ``bool.must`` with an ``analyze_wildcard`` query_string,
        then the supplied ``aggs_body`` is attached.

        Returns a **list** (matching the pySigma convention) containing a
        single dict that can be sent directly to ``POST /<index>/_search``.
        """
        # Collect the Lucene query strings from all referenced rules.
        # get_conversion_result() may return raw strings (default format)
        # or dicts (dsl_lucene format) -- extract the Lucene string either way.
        lucene_parts: List[str] = []
        for ref in rule.referenced_rules:
            for q in ref.rule.get_conversion_result():
                if isinstance(q, dict):
                    # Extract Lucene query from DSL wrapper
                    try:
                        lucene_parts.append(
                            q["query"]["bool"]["must"][0]["query_string"]["query"]
                        )
                    except (KeyError, IndexError, TypeError):
                        lucene_parts.append(str(q))
                else:
                    lucene_parts.append(str(q))
        lucene_query = " OR ".join(f"({p})" for p in lucene_parts) if lucene_parts else "*"

        # Group-by fields → terms aggregation nesting
        group_fields: List[str] = rule.group_by or []

        # Build the nested terms aggregation chain with the leaf agg
        aggs = self._nest_terms_aggs(group_fields, aggs_body)

        timespan_seconds = int(rule.timespan.seconds) if rule.timespan else 300
        timespan_str = f"{timespan_seconds}s"

        return [
            {
                "query": {
                    "bool": {
                        "must": [
                            {
                                "query_string": {
                                    "query": lucene_query,
                                    "analyze_wildcard": True,
                                }
                            },
                            {
                                "range": {
                                    "@timestamp": {"gte": f"now-{timespan_str}"}
                                }
                            },
                        ]
                    }
                },
                "aggs": aggs,
                "size": 0,
            }
        ]

    @staticmethod
    def _nest_terms_aggs(
        group_fields: List[str], leaf_aggs: Dict
    ) -> Dict:
        """Build nested ``terms`` aggregations for the group-by fields.

        If *group_fields* is ``["source.ip", "user.name"]`` and *leaf_aggs*
        contains a ``bucket_selector``, the result looks like::

            {
                "by_source.ip": {
                    "terms": {"field": "source.ip", "size": 10000},
                    "aggs": {
                        "by_user.name": {
                            "terms": {"field": "user.name", "size": 10000},
                            "aggs": { ...leaf_aggs... }
                        }
                    }
                }
            }

        Without group fields, the leaf aggs are wrapped in a ``filters``
        aggregation with a single bucket for all matched events, because a
        ``bucket_selector`` must sit inside a multi-bucket aggregation::

            {
                "all_events": {
                    "filters": {"filters": {"all": {"match_all": {}}}},
                    "aggs": { ...leaf_aggs... }
                }
            }
        """
        if not group_fields:
            return {
                "all_events": {
                    "filters": {"filters": {"all": {"match_all": {}}}},
                    "aggs": leaf_aggs,
                }
            }

        # Build inside-out: start with the innermost field
        current_aggs = leaf_aggs
        for field in reversed(group_fields):
            current_aggs = {
                f"by_{field}": {
                    "terms": {"field": field, "size": 10000},
                    "aggs": current_aggs,
                }
            }
        return current_aggs

    def convert_correlation_event_count_rule(
        self,
        rule: "SigmaCorrelationRule",
        output_format: Optional[str] = None,
        method: str = "default",
    ) -> List[Dict]:
        """Convert an event_count correlation rule to an ES aggregation query.

        Generates a ``terms`` aggregation (per group-by field) with a
        ``bucket_selector`` that filters buckets by the count condition.

        Example Sigma correlation::

            correlation:
                type: event_count
                rules:
                    - base_rule
                group-by:
                    - source.ip
                timespan: 10m
                condition:
                    gte: 5

        Produces::

            POST /<index>/_search
            {
              "size": 0,
              "query": { "bool": { "must": [<lucene query>, <time range>] } },
              "aggs": {
                "by_source.ip": {
                  "terms": { "field": "source.ip", "size": 10000 },
                  "aggs": {
                    "count_check": {
                      "bucket_selector": {
                        "buckets_path": { "count": "_count" },
                        "script": "params.count >= 5"
                      }
                    }
                  }
                }
              }
            }
        """
        from sigma.correlations import SigmaCorrelationCondition

        cond = rule.condition
        if not isinstance(cond, SigmaCorrelationCondition):
            raise SigmaFeatureNotSupportedByBackendError(
                "Extended correlation conditions are not supported by the Lucene backend."
            )

        op = self._condition_op_to_script.get(cond.op, ">=")
        count = cond.count

        leaf_aggs = {
            "count_check": {
                "bucket_selector": {
                    "buckets_path": {"count": "_count"},
                    "script": f"params.count {op} {count}",
                }
            }
        }

        return self._build_correlation_query(rule, leaf_aggs)

    def convert_correlation_value_count_rule(
        self,
        rule: "SigmaCorrelationRule",
        output_format: Optional[str] = None,
        method: str = "default",
    ) -> List[Dict]:
        """Convert a value_count correlation rule to an ES aggregation query.

        Generates a ``terms`` aggregation (per group-by field) with a
        ``cardinality`` sub-aggregation on the target field, followed by a
        ``bucket_selector`` that filters buckets by the distinct count.

        Example Sigma correlation::

            correlation:
                type: value_count
                rules:
                    - base_rule
                group-by:
                    - source.ip
                timespan: 15m
                condition:
                    field: user.name
                    gte: 10

        Produces::

            POST /<index>/_search
            {
              "size": 0,
              "query": { "bool": { "must": [<lucene query>, <time range>] } },
              "aggs": {
                "by_source.ip": {
                  "terms": { "field": "source.ip", "size": 10000 },
                  "aggs": {
                    "distinct_values": {
                      "cardinality": { "field": "user.name" }
                    },
                    "count_check": {
                      "bucket_selector": {
                        "buckets_path": { "count": "distinct_values" },
                        "script": "params.count >= 10"
                      }
                    }
                  }
                }
              }
            }
        """
        from sigma.correlations import SigmaCorrelationCondition

        cond = rule.condition
        if not isinstance(cond, SigmaCorrelationCondition):
            raise SigmaFeatureNotSupportedByBackendError(
                "Extended correlation conditions are not supported by the Lucene backend."
            )

        op = self._condition_op_to_script.get(cond.op, ">=")
        count = cond.count
        distinct_field = cond.fieldref
        if not distinct_field:
            raise SigmaFeatureNotSupportedByBackendError(
                "value_count correlation requires a 'field' in the condition."
            )

        leaf_aggs = {
            "distinct_values": {
                "cardinality": {"field": distinct_field}
            },
            "count_check": {
                "bucket_selector": {
                    "buckets_path": {"count": "distinct_values"},
                    "script": f"params.count {op} {count}",
                }
            },
        }

        return self._build_correlation_query(rule, leaf_aggs)

    def finish_query(self, rule, query, state):
        """Override to pass correlation dicts through without string formatting."""
        if isinstance(query, dict):
            return query
        return super().finish_query(rule, query, state)

    def convert_correlation_temporal_rule(self, rule, output_format=None, method="default"):
        raise SigmaFeatureNotSupportedByBackendError(
            "Temporal correlation rules are not supported by the Lucene backend. Use the EQL backend instead."
        )

    def convert_correlation_temporal_ordered_rule(self, rule, output_format=None, method="default"):
        raise SigmaFeatureNotSupportedByBackendError(
            "Temporal ordered correlation rules are not supported by the Lucene backend. Use the EQL backend instead."
        )

    def finalize_output_threat_model(self, tags: List[SigmaRuleTag]) -> Iterable[Dict]:
        from sigma.data.mitre_attack import mitre_attack_tactics, mitre_attack_techniques
        
        attack_tags = [t for t in tags if t.namespace == "attack"]
        if not len(attack_tags) >= 2:
            return []

        techniques = [
            tag.name.upper() for tag in attack_tags if re.match(r"[tT]\d{4}", tag.name)
        ]
        tactics = [
            tag.name.lower()
            for tag in attack_tags
            if not re.match(r"[tT]\d{4}", tag.name)
        ]

        for tactic, technique in zip(tactics, techniques):
            if (
                not tactic or not technique
            ):  # Only add threat if tactic and technique is known
                continue

            try:
                if "." in technique:  # Contains reference to Mitre Att&ck subtechnique
                    sub_technique = technique
                    technique = technique[0:5]
                    sub_technique_name = mitre_attack_techniques[sub_technique]

                    sub_techniques = [
                        {
                            "id": sub_technique,
                            "reference": f"https://attack.mitre.org/techniques/{sub_technique.replace('.', '/')}",
                            "name": sub_technique_name,
                        }
                    ]
                else:
                    sub_techniques = []

                tactic_id = [
                    id
                    for (id, name) in mitre_attack_tactics.items()
                    if name == tactic.replace("_", "-")
                ][0]
                technique_name = mitre_attack_techniques[technique]
            except (IndexError, KeyError):
                # Occurs when Sigma Mitre Att&ck list is out of date
                continue

            yield {
                "tactic": {
                    "id": tactic_id,
                    "reference": f"https://attack.mitre.org/tactics/{tactic_id}",
                    "name": tactic.title().replace("_", " "),
                },
                "framework": "MITRE ATT&CK",
                "technique": [
                    {
                        "id": technique,
                        "reference": f"https://attack.mitre.org/techniques/{technique}",
                        "name": technique_name,
                        "subtechnique": sub_techniques,
                    }
                ],
            }

        for tag in attack_tags:
            tags.remove(tag)

    def finalize_query_dsl_lucene(
        self, rule: SigmaRule, query: Union[str, Dict], index: int, state: ConversionState
    ) -> Dict:
        # Correlation rules already return a complete dict from their
        # convert_correlation_*_rule methods -- pass through as-is.
        if isinstance(query, dict):
            return query
        return {
            "query": {
                "bool": {
                    "must": [
                        {"query_string": {"query": query, "analyze_wildcard": True}}
                    ]
                }
            }
        }

    def finalize_output_dsl_lucene(self, queries: List[Dict]) -> List[Dict]:
        return list(queries)

    def _reject_correlation_rule(self, rule, output_format: str) -> None:
        """
        Correlation rules are converted into a query DSL body with aggregations. The rule and
        saved search formats embed a Lucene query string, so they can't carry it.
        """
        if isinstance(rule, SigmaCorrelationRule):
            raise SigmaFeatureNotSupportedByBackendError(
                f"Correlation rules are not supported by the output format '{output_format}'. "
                "Use the output format 'dsl_lucene' instead."
            )

    def finalize_query_kibana_ndjson(
        self, rule: SigmaRule, query: str, index: int, state: ConversionState
    ) -> Dict:
        self._reject_correlation_rule(rule, "kibana_ndjson")
        # TODO: implement the per-query output for the output format kibana here. Usually, the
        # generated query is embedded into a template, e.g. a JSON format with additional
        # information from the Sigma rule.
        columns = []
        if isinstance(self.index_names, str):
            index = self.index_names
        else:
            index = ""
        ndjson = {
            "id": str(rule.id),
            "type": "search",
            "attributes": {
                "title": f"SIGMA - {rule.title}",
                "description": rule.description,
                "hits": 0,
                "columns": columns,
                "sort": ["@timestamp", "desc"],
                "version": 1,
                "kibanaSavedObjectMeta": {
                    "searchSourceJSON": str(
                        json.dumps(
                            {
                                "index": index,
                                "filter": [],
                                "highlight": {
                                    "pre_tags": ["@kibana-highlighted-field@"],
                                    "post_tags": ["@/kibana-highlighted-field@"],
                                    "fields": {"*": {}},
                                    "require_field_match": False,
                                    "fragment_size": 2147483647,
                                },
                                "query": {
                                    "query_string": {
                                        "query": query,
                                        "analyze_wildcard": True,
                                    }
                                },
                            }
                        )
                    )
                },
            },
            "references": [
                {
                    "id": index,
                    "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                    "type": "index-pattern",
                }
            ],
        }
        return ndjson

    def finalize_output_kibana_ndjson(self, queries: List[str]) -> List[Dict]:
        # TODO: implement the output finalization for all generated queries for the format kibana
        # here. Usually, the single generated queries are embedded into a structure, e.g. some
        # JSON or XML that can be imported into the SIEM.
        return list(queries)

    def finalize_query_siem_rule(
        self, rule: SigmaRule, query: str, index: int, state: ConversionState
    ) -> Dict:
        """
        Create SIEM Rules in JSON Format. These rules could be imported into Kibana using the
        Create Rule API https://www.elastic.co/guide/en/kibana/8.6/create-rule-api.html
        This API (and generated data) is NOT the same like importing Detection Rules via:
        Kibana -> Security -> Alerts -> Manage Rules -> Import
        If you want to have a nice importable NDJSON File for the Security Rule importer
        use pySigma Format 'siem_rule_ndjson' instead.
        """
        self._reject_correlation_rule(rule, "siem_rule")

        siem_rule = {
            "name": f"SIGMA - {rule.title}",
            "consumer": "siem",
            "enabled": True,
            "throttle": None,
            "schedule": {
                "interval": f"{self.schedule_interval}{self.schedule_interval_unit}"
            },
            "params": {
                "author": [rule.author] if rule.author is not None else [],
                "description": (
                    rule.description
                    if rule.description is not None
                    else "No description"
                ),
                "ruleId": str(rule.id),
                "falsePositives": rule.falsepositives,
                "from": f"now-{self.schedule_interval}{self.schedule_interval_unit}-{self.loopback_time}{self.loopback_unit}",
                "immutable": False,
                "license": (
                    rule.license 
                    if rule.license is not None 
                    else "DRL"
                ),
                "outputIndex": "",
                "maxSignals": 100,
                "riskScore": (
                    0
                    if rule.level is not None
                    and str(rule.level.name).lower() == "informational"
                    else (
                        self.severity_risk_mapping[rule.level.name]
                        if rule.level is not None
                        else 21
                    )
                ),
                "riskScoreMapping": [],
                "severity": (
                    "low"
                    if rule.level is None
                    or str(rule.level.name).lower() == "informational"
                    else str(rule.level.name).lower()
                ),
                "severityMapping": [],
                "threat": list(self.finalize_output_threat_model(rule.tags)),
                "to": "now",
                "references": rule.references,
                "version": 1,
                "exceptionsList": [],
                "relatedIntegrations": [],
                "requiredFields": [],
                "setup": "",
                "type": "query",
                "language": "lucene",
                "index": self.index_names,
                "query": query,
                "filters": [],
            },
            "rule_type_id": "siem.queryRule",
            "tags": [f"{n.namespace}-{n.name}" for n in rule.tags],
            "notify_when": "onActiveAlert",
            "actions": [],
        }
        return siem_rule

    def finalize_output_siem_rule(self, queries: List[Dict]) -> Dict:
        return list(queries)

    def finalize_query_siem_rule_ndjson(
        self, rule: SigmaRule, query: str, index: int, state: ConversionState
    ) -> Dict:
        """
        Generating SIEM/Detection Rules in NDJSON Format. Compatible with

        https://www.elastic.co/guide/en/security/8.6/rules-ui-management.html#import-export-rules-ui
        """
        self._reject_correlation_rule(rule, "siem_rule_ndjson")

        siem_rule = {
            "id": str(rule.id),
            "name": f"SIGMA - {rule.title}",
            "enabled": True,
            "throttle": "no_actions",
            "interval": f"{self.schedule_interval}{self.schedule_interval_unit}",
            "author": [rule.author] if rule.author is not None else [],
            "description": (
                rule.description if rule.description is not None else "No description"
            ),
            "rule_id": str(rule.id),
            "false_positives": rule.falsepositives,
            "from": f"now-{self.schedule_interval}{self.schedule_interval_unit}-{self.loopback_time}{self.loopback_unit}",
            "immutable": False,
            "license": (
                rule.license 
                if rule.license is not None 
                else "DRL"
            ),
            "output_index": "",
            "max_signals": 100,
            "risk_score": (
                self.severity_risk_mapping[rule.level.name]
                if rule.level is not None
                else 21
            ),
            "risk_score_mapping": [],
            # Elastic Security severities are low, medium, high and critical.
            "severity": (
                "low"
                if rule.level is None
                or str(rule.level.name).lower() == "informational"
                else str(rule.level.name).lower()
            ),
            "severity_mapping": [],
            "threat": list(self.finalize_output_threat_model(rule.tags)),
            "tags": [f"{n.namespace}-{n.name}" for n in rule.tags],
            "to": "now",
            "references": rule.references,
            "version": 1,
            "exceptions_list": [],
            "related_integrations": [],
            "required_fields": [],
            "setup": "",
            "type": "query",
            "language": "lucene",
            "index": self.index_names,
            "query": query,
            "filters": [],
            "actions": [],
        }
        return siem_rule

    def finalize_output_siem_rule_ndjson(self, queries: List[Dict]) -> Dict:
        return list(queries)
