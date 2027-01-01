import re
import json
from typing import (
    Iterable,
    ClassVar,
    Dict,
    List,
    Optional,
    Pattern,
    Tuple,
    Union,
    Any,
    cast,
)

from sigma.conversion.state import ConversionState
from sigma.rule import SigmaRule, SigmaRuleTag
from sigma.correlations import (
    SigmaCorrelationRule,
    SigmaCorrelationCondition,
    SigmaCorrelationConditionOperator,
    SigmaCorrelationTimespan,
)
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
    CompareOperators,
    SigmaCompareExpression,
    SigmaNull,
    SigmaFieldReference,
    SpecialChars,
    SigmaString,
    SigmaCasedString,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
)
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
import ipaddress
import sigma


class EqlBackend(LuceneRegexMixin, TextQueryBackend):
    """
    Elasticsearch event query language backend. Generates query strings described here in the
    Elasticsearch documentation:

    https://www.elastic.co/guide/en/elasticsearch/reference/current/eql.html
    """

    # A descriptive name of the backend
    name: ClassVar[str] = "Elasticsearch EQL"
    # Output formats provided by the backend as name -> description mapping.
    # The name should match to finalize_output_<name>.
    formats: ClassVar[Dict[str, str]] = {
        "default": "Plain Elasticsearch EQL queries.",
        "eqlapi": "Plain EQL queries ready for '/_eql/search' API endpoint.",
        "siem_rule": "Elasticsearch EQL queries as SIEM Rule.",
        "siem_rule_ndjson": "Elasticsearch EQL Query as SIEM Rules in NDJSON Format.",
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
    or_token: ClassVar[str] = "or"
    and_token: ClassVar[str] = "and"
    not_token: ClassVar[str] = "not"
    # Token inserted between field and value (without separator)
    eq_token: ClassVar[str] = ":"

    # Field names that are not plain (dotted) identifiers are quoted with backticks. Each
    # segment must start with an ASCII letter, _ or @, contain only ASCII letters, digits, _
    # and @, and must not be an EQL keyword (e.g. event.sequence).
    eql_keywords: ClassVar[Tuple[str, ...]] = tuple(
        "and any by false in join like maxspan not null of or regex sample sequence true "
        "until where with".split()
    )
    field_quote: ClassVar[str] = "`"
    field_quote_pattern: ClassVar[Pattern] = re.compile(
        r"^(?!(?:{kw})(?:\.|$))[A-Za-z_@][A-Za-z0-9_@]*"
        r"(?:\.(?!(?:{kw})(?:\.|$))[A-Za-z_@][A-Za-z0-9_@]*)*$".replace(
            "{kw}", "|".join(eql_keywords)
        )
    )
    field_quote_pattern_negation: ClassVar[bool] = True
    # A backtick inside a quoted field name is escaped by doubling it.
    field_escape: ClassVar[str] = "`"
    field_escape_quote: ClassVar[bool] = True

    # Values
    # string quoting character (added as escaping character)
    str_quote: ClassVar[str] = '"'
    str_quote_pattern: ClassVar[Pattern] = re.compile(r"^$|.*")
    str_quote_pattern_negation: ClassVar[bool] = False
    # Escaping character for special characrers inside string
    escape_char: ClassVar[str] = "\\"
    # Character used as multi-character wildcard
    wildcard_multi: ClassVar[str] = "*"
    # Character used as single-character wildcard
    wildcard_single: ClassVar[str] = "?"
    # Characters quoted in addition to wildcards and string quote
    # add_escaped: ClassVar[str] = '+-=&|!(){}[]<>^"~*?:\\/ '
    add_escaped: ClassVar[str] = '\\"'
    # Control characters can't appear raw in EQL strings, they are written as escape sequences
    # (see quote_string and convert_value_re).
    control_char_escapes: ClassVar[Dict[str, str]] = {
        "\n": "\\n",
        "\r": "\\r",
        "\t": "\\t",
    }
    bool_values: ClassVar[Dict[bool, str]] = (
        {  # Values to which boolean values are mapped.
            True: "true",
            False: "false",
        }
    )

    # Regular expressions
    # Regular expression query as format string with placeholders {field} and {regex}
    # regex is case-sensitive like Sigma re. The i flag is part of the translated pattern
    # (a becomes [aA]): regex~ doesn't ignore the case of character class ranges such as
    # [a-f] in Elasticsearch 8.x.
    re_expression: ClassVar[str] = '{field} regex "{regex}"'
    # Used for case-insensitive string matching when a literal * or ? prevents using :, like~
    # or like. The generated pattern only contains escaped literals and .*/. wildcards (no
    # character classes), so regex~ is safe even where [a-f] ranges would be affected.
    case_insensitive_re_expression: ClassVar[str] = '{field} regex~ "{regex}"'
    re_flags: ClassVar[Dict[SigmaRegularExpressionFlag, str]] = {
        SigmaRegularExpressionFlag.IGNORECASE: "",
        # m is refused by the translation, s needs no change
        SigmaRegularExpressionFlag.MULTILINE: "",
        SigmaRegularExpressionFlag.DOTALL: "",
    }
    re_native_ignore_case: ClassVar[bool] = False
    # Character used for escaping in regular expressions
    re_escape_char: ClassVar[str] = "\\"
    # " ends the EQL string; the translated regex writes a literal " as \" (a Lucene operator).
    # / is a plain character in EQL strings and Lucene regex (EQL rejects \/).
    re_escape: ClassVar[Tuple[str]] = ('"',)
    # Escape the escape char for JSON compatibility.
    # According to Elastic documentation, backslash is used for escaping in JSON,
    # so backslashes in regex patterns must be escaped to ensure compatibility when
    # queries are embedded in JSON bodies.
    re_escape_escape_char: ClassVar[bool] = True

    # Case sensitive string matching expression. String is quoted/escaped like a normal string.
    # Placeholders {field} and {value} are replaced with field name and quoted/escaped string.
    # == compares literally; values with wildcards use the case-sensitive like operator.
    case_sensitive_match_expression: ClassVar[Optional[str]] = "{field} == {value}"
    case_sensitive_wildcard_match_expression: ClassVar[str] = "{field} like {value}"
    # Operator for lists of case-sensitive (|cased) values
    or_in_operator_case_sensitive: ClassVar[str] = " like "

    # cidr expressions
    # CIDR expression query as format string with placeholders {field} = {value}
    cidr_expression: ClassVar[str] = 'cidrMatch({field}, "{network}/{prefixlen}")'

    # Numeric comparison operators
    # Compare operation query as format string with placeholders {field}, {operator} and {value}
    compare_op_expression: ClassVar[str] = "{field} {operator} {value}"
    # Mapping between CompareOperators elements and strings used as replacement
    # for {operator} in compare_op_expression
    compare_operators: ClassVar[Dict[CompareOperators, str]] = {
        CompareOperators.LT: "<",
        CompareOperators.LTE: "<=",
        CompareOperators.GT: ">",
        CompareOperators.GTE: ">=",
    }

    # Null/None expressions
    # Expression for field has null value as format string with {field} placeholder for field name
    field_null_expression: ClassVar[str] = "?{field} == null"

    # Field value in list, e.g. "field in (value list)" or "field containsall (value list)"
    # Convert OR as in-expression
    convert_or_as_in: ClassVar[bool] = True
    # Convert AND as in-expression
    convert_and_as_in: ClassVar[bool] = False
    # Values in list can contain wildcards. If set to False (default)
    # only plain values are converted into in-expressions.
    in_expressions_allow_wildcards: ClassVar[bool] = True
    # The list form uses the case-sensitive 'like' operator for |cased values.
    # Evaluated by pySigma versions that convert such lists into separate
    # conditions by default and ignored by older ones.
    in_expressions_allow_cased: ClassVar[bool] = True
    # Expression for field in list of values as format string with
    # placeholders {field}, {op} and {list}
    field_in_list_expression: ClassVar[str] = "{field}{op}({list})"
    # Operator used to convert OR into in-expressions. Must be set if convert_or_as_in is set
    or_in_operator: ClassVar[str] = " like~ "
    # List element separator
    list_separator: ClassVar[str] = ", "

    # Correlations
    correlation_methods: ClassVar[Dict[str, str]] = {
        "sequence": "Ordered Sequence",
        # "sample": "Unordered Sequence", # Removed due to lack of implementation.
    }

    default_correlation_method: ClassVar[str] = "sequence"

    correlation_search_single_rule_expression: ClassVar[str] = "[any where {query}]"
    correlation_search_multi_rule_expression: ClassVar[str] = "{queries}"
    correlation_search_multi_rule_query_expression: ClassVar[str] = (
        "[any where {query}]"
    )
    correlation_search_multi_rule_query_expression_joiner: ClassVar[str] = " \n "

    default_correlation_query: ClassVar[str] = {
        "sequence": "sequence {groupby} with maxspan={timespan} \n {search} {aggregate} {condition}",
        # "sample": "sample {condition} \n [{search}] {aggregate}",
    }

    temporal_ordered_correlation_query: ClassVar[Dict[str, str]] = {
        "sequence": "sequence {groupby} with maxspan={timespan} \n {search} {aggregate} {condition}"
    }

    temporal_ordered_aggregation_expression: ClassVar[Dict[str, str]] = {
        "sequence": "by {field}"
    }
    event_count_aggregation_expression: ClassVar[Dict[str, str]] = {"sequence": ""}
    event_count_condition_expression: ClassVar[Dict[str, str]] = {
        "sequence": "with runs={count}"
    }
    temporal_ordered_condition_expression: ClassVar[Dict[str, str]] = {
        "sequence": "with runs={count}"
    }
    # Bounds of the EQL "with runs" value. Elasticsearch accepts 1 to 100, but a sequence needs
    # at least two items, so a single repeated item needs at least two runs.
    event_count_runs_min: ClassVar[int] = 2
    event_count_runs_max: ClassVar[int] = 100
    groupby_expression_nofield: ClassVar = {"sequence": ""}
    groupby_expression: ClassVar[Dict[str, str]] = {"sequence": "by {fields}"}
    groupby_field_expression: ClassVar[Dict[str, str]] = {"sequence": "{field}"}
    groupby_field_expression_joiner: ClassVar[Dict[str, str]] = {"sequence": ", "}

    # Values not bound to a field (keywords) are rejected, see convert_condition_val_str.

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

    def escape_control_chars(self, s: str) -> str:
        """Write line breaks and tabs as \\n, \\r and \\t. EQL rejects raw line breaks in
        strings and all three after a backslash."""
        for char, escaped in self.control_char_escapes.items():
            s = s.replace(char, escaped)
        return s

    def quote_string(self, s: str) -> str:
        return super().quote_string(self.escape_control_chars(s))

    def convert_value_re(self, r, state):
        return self.escape_control_chars(super().convert_value_re(r, state))

    @staticmethod
    def _is_field_null_condition(cond: ConditionItem) -> bool:
        return isinstance(cond, ConditionFieldEqualsValueExpression) and isinstance(
            cond.value, SigmaNull
        )

    def _reject_keyword(self, cond: ConditionValueExpression) -> None:
        raise SigmaFeatureNotSupportedByBackendError(
            "Keyword (unbound value) searches are not supported by the EQL backend: EQL has no "
            "full-text search, a bare string is not a valid condition.",
            source=cond.source,
        )

    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str:
        self._reject_keyword(cond)

    def convert_condition_val_num(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str:
        self._reject_keyword(cond)

    def convert_condition_val_re(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str:
        self._reject_keyword(cond)

    def convert_correlation_temporal_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: str = "default",
    ) -> List[str]:
        """Unordered temporal correlations have no valid EQL equivalent: a sequence enforces the
        order, and a sample has no time window (maxspan) and requires a join key."""
        raise SigmaFeatureNotSupportedByBackendError(
            "Temporal correlation rules are not supported by the EQL backend: EQL samples have no "
            "time window. Use temporal_ordered (EQL sequence) if the order of events is known.",
            source=rule.source,
        )

    def convert_timespan(
        self,
        timespan: SigmaCorrelationTimespan,
        output_format: Optional[str] = None,
        method: Optional[str] = None,
    ) -> str:
        """EQL maxspan only accepts the units ms, s, m, h and d. Weeks are converted to days,
        months and years (no fixed length) to seconds as defined by pySigma."""
        if timespan.unit in ("s", "m", "h", "d"):
            return f"{timespan.count}{timespan.unit}"
        if timespan.unit == "w":
            return f"{timespan.count * 7}d"
        return f"{timespan.seconds}s"

    def is_ip(self, value: ConditionFieldEqualsValueExpression) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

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

    def convert_condition_field_eq_field(
        self, cond: SigmaFieldReference, state: ConversionState
    ) -> Any:
        raise SigmaFeatureNotSupportedByBackendError(
            "ES EQL backend can't handle field references."
        )

    @staticmethod
    def _contains_literal_wildcard(value: SigmaString) -> bool:
        """True if the value contains a literal * or ?, which EQL strings cannot escape."""
        return any(
            isinstance(part, str) and ("*" in part or "?" in part) for part in value.s
        )

    def convert_condition_field_eq_val_str_literal_wildcard(
        self,
        cond: ConditionFieldEqualsValueExpression,
        state: ConversionState,
        case_sensitive: bool,
    ) -> str:
        """Match a string containing literal * or ? with a regex instead of :, like~ or like.

        EQL strings have no escape for * and ?, so the string operators would either drop the
        backslash or make the lexer reject the query. The SigmaString regex keeps unescaped
        wildcards as .*/., and the anchors retain whole-value equality semantics through the
        Lucene regex translation.
        """
        regex = SigmaRegularExpression("^" + str(cond.value.to_regex().regexp) + "$")
        expr = (
            self.re_expression
            if case_sensitive
            else self.case_insensitive_re_expression
        )
        return expr.format(
            field=self.escape_and_quote_field(cond.field),
            regex=self.convert_value_re(regex, state),
        )

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:  # pragma: no cover
        """Conversion of field = string value expressions"""
        if self._contains_literal_wildcard(cond.value):
            return self.convert_condition_field_eq_val_str_literal_wildcard(
                cond, state, case_sensitive=False
            )
        if (  # Use '==' as operator for empty string or ip addresses
            cond.value.convert() == "" or self.is_ip(cond.value)
        ):
            expr = "{field}" + "==" + "{value}"
            value = cond.value
            return expr.format(
                field=self.escape_and_quote_field(cond.field),
                value=self.convert_value_str(value, state),
            )
        else:
            return super().convert_condition_field_eq_val_str(cond, state)

    def convert_condition_field_eq_val_num(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Conversion of field = number value expressions.

        Numeric values are compared with the case-sensitive '==' operator so
        the right-hand operand can stay an unquoted number:

            event.code == 3

        Unlike ':' (which requires a string operand), '==' supports numeric
        operands natively, so no quoting is needed here.
        """
        expr = "{field}" + "==" + "{value}"
        return expr.format(
            field=self.escape_and_quote_field(cond.field),
            value=cond.value,
        )

    def convert_condition_field_eq_val_bool(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Conversion of field = boolean value expressions.

        Booleans are compared with '==' because ':' only accepts string
        operands:

            file.code_signature.signed == true
        """
        return (
            self.escape_and_quote_field(cond.field)
            + "=="
            + self.bool_values[cond.value.boolean]
        )

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """|cased values with wildcards are matched with like, == would compare the
        wildcard characters literally."""
        if self._contains_literal_wildcard(cond.value):
            return self.convert_condition_field_eq_val_str_literal_wildcard(
                cond, state, case_sensitive=True
            )
        if cond.value.contains_special():
            return self.case_sensitive_wildcard_match_expression.format(
                field=self.escape_and_quote_field(cond.field),
                value=self.convert_value_str(cond.value, state),
            )
        return super().convert_condition_field_eq_val_str_case_sensitive(cond, state)

    def decide_convert_condition_as_in_expression(
        self, cond: Union[ConditionOR, ConditionAND], state: ConversionState
    ) -> bool:
        """Use the list form only for lists of strings that are not IP addresses.

        'like~' requires string operands on both sides, so Elasticsearch
        rejects it on numeric and ip fields. Lists that contain a number or an
        IP address are converted as separate conditions, each with the
        operator of its scalar form:

            destination.port==80 or destination.port==443

        A list is either case-insensitive (like~) or |cased (like), not mixed.
        """
        if not all(
            isinstance(arg, ConditionFieldEqualsValueExpression)
            and isinstance(arg.value, SigmaString)
            and not self.is_ip(arg.value)
            for arg in cond.args
        ):
            return False
        if len({isinstance(arg.value, SigmaCasedString) for arg in cond.args}) > 1:
            return False
        if any(self._contains_literal_wildcard(arg.value) for arg in cond.args):
            return False
        return super().decide_convert_condition_as_in_expression(cond, state)

    def convert_condition_as_in_expression(
        self, cond: ConditionOR, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Conversion of field in value list conditions.

        Only reached for lists of strings, see
        decide_convert_condition_as_in_expression.
        """
        if self.field_in_list_expression is None or self.list_separator is None:
            raise NotImplementedError("Field in list expressions are not supported by the backend")
        if not all(
            isinstance(arg, ConditionFieldEqualsValueExpression) for arg in cond.args
        ):  # All arguments must be field equals value expressions, legitimates casts below
            raise TypeError(
                "Field in list expression requires all arguments to be ConditionFieldEqualsValueExpression"
            )
        field_name = cast(ConditionFieldEqualsValueExpression, cond.args[0]).field
        if {cast(ConditionFieldEqualsValueExpression, arg).field for arg in cond.args} != {
            field_name
        }:
            raise ValueError("Field in list expression requires all fields to be the same")
        values = [
            self.convert_value_str(cast(ConditionFieldEqualsValueExpression, arg).value, state)
            for arg in cond.args
        ]

        return self.field_in_list_expression.format(
            field=self.escape_and_quote_field(field_name),
            op=(
                self.or_in_operator_case_sensitive
                if isinstance(cond, ConditionOR)
                and all(
                    isinstance(
                        cast(ConditionFieldEqualsValueExpression, arg).value,
                        SigmaCasedString,
                    )
                    for arg in cond.args
                )
                else (
                    self.or_in_operator
                    if isinstance(cond, ConditionOR)
                    else self.and_in_operator
                )
            ),
            list=self.list_separator.join(values),
        )

    def convert_condition_not(
        self, cond: ConditionNOT, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """When checking if a field is not null, convert "NOT NOT _exists_:field" to "_exists_:field"."""
        if EqlBackend._is_field_null_condition(cond.args[0]):
            return f"?{self.escape_and_quote_field(cond.args[0].field)} != null"

        return super().convert_condition_not(cond, state)

    def convert_condition_field_eq_val_cidr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        if getattr(cond.value.network.network_address, "scope_id", None) is not None:
            # An IPv6 zone ID ("fe80::1%eth0") is free text that would end up in the query.
            raise SigmaFeatureNotSupportedByBackendError(
                "CIDR values with an IPv6 zone ID are not supported by the EQL backend.",
                source=cond.source,
            )
        # pySigma fills cidr_expression with the raw field name, so the field is quoted here
        # like in every other expression.
        network = cond.value.network
        return self.cidr_expression.format(
            field=self.escape_and_quote_field(cond.field),
            network=network.network_address,
            prefixlen=network.prefixlen,
        )

    def convert_correlation_condition_from_template(
        self,
        cond: Any,
        referenced_rules: Any,
        correlation_type: Any,
        method: str,
    ) -> str:
        """
        EQL expresses an event count only as "with runs=n", which matches n consecutive events,
        i.e. "at least n". Map the Sigma condition operator to a runs value and reject operators
        and counts that "with runs" cannot express, instead of silently ignoring the operator.
        """
        if correlation_type != "event_count":
            return super().convert_correlation_condition_from_template(
                cond, referenced_rules, correlation_type, method
            )

        if not isinstance(cond, SigmaCorrelationCondition):
            raise SigmaFeatureNotSupportedByBackendError(
                "Extended event_count correlation conditions are not supported by the EQL backend."
            )
        if cond.op == SigmaCorrelationConditionOperator.GTE:
            runs = cond.count
        elif cond.op == SigmaCorrelationConditionOperator.GT:
            runs = cond.count + 1
        else:
            raise SigmaFeatureNotSupportedByBackendError(
                f"The EQL backend supports only the gte and gt operators in event_count correlation "
                f"conditions, not {cond.op.name.lower()}."
            )
        if not self.event_count_runs_min <= runs <= self.event_count_runs_max:
            raise SigmaFeatureNotSupportedByBackendError(
                f"The EQL backend requires event_count correlation conditions that result in "
                f"{self.event_count_runs_min} to {self.event_count_runs_max} runs, "
                f"the condition results in {runs}."
            )

        return self._format_template(
            self.event_count_condition_expression[method],
            count=runs,
        )

    def compare_precedence(self, outer: ConditionItem, inner: ConditionItem) -> bool:
        """Override precedence check for null field conditions."""
        if isinstance(inner, ConditionNOT) and EqlBackend._is_field_null_condition(
            inner.args[0]
        ):
            # inner will turn into "_exists_:field", no parentheses needed
            return True

        if EqlBackend._is_field_null_condition(inner):
            # inner will turn into "NOT _exists_:field", force parentheses
            return False

        return super().compare_precedence(outer, inner)

    def finalize_query(
        self,
        rule: SigmaRule,
        query: Union[str, DeferredQueryExpression],
        index: int,
        state: ConversionState,
        output_format: str,
    ) -> Union[str, DeferredQueryExpression]:
        # Save the processed index back to the processing state
        index_state = state.processing_state.get("index")
        if not index_state:
            index_state = self.index_names
        if not isinstance(index_state, list):
            index_state = [index_state]

        # Handle the case where the base rule does not specify a groupby field but the backend adds the expression anyway
        temporal_ordered_expression_pattern = re.compile(r"by (?:None)? with runs=\d+$")
        m = re.search(temporal_ordered_expression_pattern, query) # Returns None if not found
        if m:
            query = query[:m.start()] + query[m.end():] # Strip the matched string from the query

        # Save the processed index back to the processing state
        state.processing_state["index"] = index_state
        return super().finalize_query(rule, query, index, state, output_format)

    def finalize_query_default(
        self, rule: SigmaRule, query: str, index: int, state: ConversionState
    ) -> str:
        """
        Output a plain EQL query as a string. No metadata from the Sigma rule is outputted.
        Use in the Correlation tab of Security Timeline (https://www.elastic.co/docs/solutions/security/investigate/timeline)
        Or in a new detection rule (https://www.elastic.co/docs/solutions/security/detect-and-alert/create-detection-rule#create-eql-rule)
        """
        if isinstance(rule, SigmaCorrelationRule):
            return f"{query}"
        return f"any where {query}"

    def finalize_output_default(self, queries: List[str]) -> List[str]:
        return list(queries)

    def finalize_query_eqlapi(
        self, rule: SigmaRule, query: str, index: int, state: ConversionState
    ) -> Dict:
        """
        Create EQL Queries ready to be used against the '/{index_pattern}_eql/search' API Endpoint.
        Reference: https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-eql-search
        """
        if isinstance(rule, SigmaCorrelationRule):
            query_body = {
                "query": f"{query}"
            }
        else:
            query_body = {
                "query": f"any where {query}"
            }
        return query_body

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

    def finalize_output_eqlapi(self, queries: List[str]) -> Any:
        # TODO: implement the output finalization for all generated queries for the format {{ format }} here. Usually,
        # the single generated queries are embedded into a structure, e.g. some JSON or XML that can be imported into
        # the SIEM.
        # TODO: proper type annotation. Sigma CLI supports:
        # - str: output as is.
        # - bytes: output in file only (e.g. if a zip package is output).
        # - dict: output serialized as JSON.
        # - list of str: output each item as is separated by two newlines.
        # - list of dict: serialize each item as JSON and output all separated by newlines.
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
        if "index" in state.processing_state:
            index = state.processing_state["index"]
            if isinstance(index, list):
                self.index_names = index
            if isinstance(index, str):
                self.index_names = [index]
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
                    self.severity_risk_mapping[rule.level.name]
                    if rule.level is not None
                    else 21
                ),
                "riskScoreMapping": [],
                # Kibana knows low, medium, high and critical, no informational.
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
                "type": "eql",
                "language": "eql",
                "index": self.index_names,
                "query": (
                    f"any where {query}" if not isinstance(rule, SigmaCorrelationRule) else f"{query}"
                ),
                "filters": [],
            },
            "rule_type_id": "siem.eqlRule",
            "notify_when": "onActiveAlert",
            "tags": [f"{n.namespace}-{n.name}" for n in rule.tags],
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
        if "index" in state.processing_state:
            index = state.processing_state["index"]
            if isinstance(index, list):
                self.index_names = index
            if isinstance(index, str):
                self.index_names = [index]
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
            "severity": (
                "low"
                if rule.level is None or str(rule.level.name).lower() == "informational"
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
            "type": "eql",
            "language": "eql",
            "index": self.index_names,
            "query": (
                f"any where {query}" if not isinstance(rule, SigmaCorrelationRule) else f"{query}"
            ),
            "filters": [],
            "actions": [],
        }
        return siem_rule

    def finalize_output_siem_rule_ndjson(self, queries: List[Dict]) -> Dict:
        return list(queries)
