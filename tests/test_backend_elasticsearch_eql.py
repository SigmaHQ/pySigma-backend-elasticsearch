import pytest
from sigma.backends.elasticsearch.elasticsearch_eql import EqlBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError


@pytest.fixture(name="eql_backend")
def fixture_eql_backend():
    return EqlBackend()


def test_eql_and_expression(eql_backend: EqlBackend):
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

    assert eql_backend.convert(rule) == [
        'any where fieldA:"valueA" and fieldB:"valueB"'
    ]


def test_eql_and_expression_empty_string(eql_backend: EqlBackend):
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
                    fieldB: ''
                condition: sel
        """
    )

    assert eql_backend.convert(rule) == ['any where fieldA:"valueA" and fieldB==""']


def test_eql_or_expression(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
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
    assert eql_backend.convert(rule) == ['any where fieldA:"valueA" or fieldB:"valueB"']


def test_eql_and_or_expression(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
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
    assert eql_backend.convert(rule) == [
        'any where (fieldA like~ ("valueA1", "valueA2")) and (fieldB like~ ("valueB1", "valueB2"))'
    ]


def test_eql_or_and_expression(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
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
    assert eql_backend.convert(rule) == [
        'any where (fieldA:"valueA1" and fieldB:"valueB1") or (fieldA:"valueA2" and fieldB:"valueB2")'
    ]


def test_eql_in_expression(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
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
                        - valueC*
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        'any where fieldA like~ ("valueA", "valueB", "valueC*")'
    ]

def test_eql_contains_expression(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|contains: value
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        'any where field:"*value*"'
    ]

def test_eql_contains_expression_trailing_backslash(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|contains: 'value\'
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        r'any where field:"*value\\*"'
    ]

def test_eql_contains_expression_trailing_backslash_multiple_values(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|contains:
                        - 'valueA\'
                        - 'valueB\'
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        r'any where field like~ ("*valueA\\*", "*valueB\\*")'
    ]


def test_eql_contains_literal_wildcards(eql_backend: EqlBackend):
    """Literal * and ? are matched with a case-insensitive regex (issue #260)."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    CommandLine|contains:
                        - ' -Filter \*'
                        - ' /\?'
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        r'any where CommandLine regex~ "(.* -Filter \\*.*)" or CommandLine regex~ "(.* /\\?.*)"'
    ]


def test_eql_equals_literal_wildcard(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 'a\*b'
                    fieldB: 'c\?d'
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        r'any where fieldA regex~ "(a\\*b)" and fieldB regex~ "(c\\?d)"'
    ]


def test_eql_cased_literal_wildcards(eql_backend: EqlBackend):
    """|cased keeps the regex case-sensitive (regex instead of regex~)."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    CommandLine|cased|contains: ' -Filter \*'
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        r'any where CommandLine regex "(.* -Filter \\*.*)"'
    ]


def test_eql_cased_equals_literal_wildcard(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|cased: 'a\?b'
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [r'any where fieldA regex "(a\\?b)"']


def test_eql_literal_wildcard_list_keeps_other_values(eql_backend: EqlBackend):
    """A list containing a literal wildcard is not merged into like~."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|contains:
                        - 'foo\*'
                        - basic
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        r'any where fieldA regex~ "(.*foo\\*.*)" or fieldA:"*basic*"'
    ]


def test_eql_windash_literal_wildcard(eql_backend: EqlBackend):
    """windash expands the value into five OR-linked regex~ conditions."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    CommandLine|windash|contains: ' -Filter \*'
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        r'any where CommandLine regex~ "(.* -Filter \\*.*)" or CommandLine regex~ "(.* /Filter \\*.*)" or CommandLine regex~ "(.* –Filter \\*.*)" or CommandLine regex~ "(.* —Filter \\*.*)" or CommandLine regex~ "(.* ―Filter \\*.*)"'
    ]


def test_eql_literal_wildcard_escaped_quote(eql_backend: EqlBackend):
    """Quote is escaped for the Lucene regex and for the enclosing EQL string."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|contains: 'say "hi" \*'
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        r'any where fieldA regex~ "(.*say \\\"hi\\\" \\*.*)"'
    ]


def test_eql_number_list(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - 80
                        - 443
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == ["any where fieldA==80 or fieldA==443"]


def test_eql_not_number_list(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - 80
                        - 443
                condition: not sel
        """
    )
    assert eql_backend.convert(rule) == ["any where not (fieldA==80 or fieldA==443)"]


def test_eql_ip_list(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - 127.0.0.1
                        - '::1'
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == ['any where fieldA=="127.0.0.1" or fieldA=="::1"']


def test_eql_mixed_list(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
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
                        - 443
                        - 127.0.0.1
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        'any where fieldA:"valueA" or fieldA==443 or fieldA=="127.0.0.1"'
    ]


def test_eql_in_expression_empty_string(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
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
                        - ''
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == ['any where fieldA like~ ("valueA", "")']


def test_eql_regex_query(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: foo.*bar
                    fieldB: foo
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        'any where fieldA regex ".*(foo.*bar).*" and fieldB:"foo"'
    ]


def test_eql_regex_query_escaped_input(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: 127\.0\.0\.1:[1-9]\d{3}
                    fieldB: foo
                    fieldC|re: foo/bar
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        r'any where fieldA regex ".*(127\\.0\\.0\\.1:[1-9]\\d{3}).*" and fieldB:"foo" and fieldC regex ".*(foo/bar).*"'
    ]


def test_eql_regex_escaped_dollar_sign(eql_backend: EqlBackend):
    """Test that regex patterns with escaped special characters like $ are properly escaped for JSON."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    username|re: \$
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [r'any where username regex ".*(\\$).*"']


def test_eql_regex_case_insensitive(eql_backend: EqlBackend):
    """regex is case-sensitive like Sigma re; the i flag is part of the translated pattern,
    as regex~ doesn't ignore the case of character class ranges in Elasticsearch 8.x."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re|i: foo[a-f]
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        'any where fieldA regex ".*([fF][oO][oO][a-fA-F]).*"'
    ]


def test_eql_cidr_query(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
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
    assert eql_backend.convert(rule) == ['any where cidrMatch(field, "192.168.0.0/16")']


def test_eql_field_name_with_whitespace(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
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
    assert eql_backend.convert(rule) == ['any where `field name`:"value"']


def test_eql_field_name_with_hyphen(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    cs-uri-query: value
                    c-useragent: ''
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        'any where `cs-uri-query`:"value" and `c-useragent`==""'
    ]


@pytest.mark.parametrize(
    "value,expected",
    [
        ('"Foo"', 'fieldA == "Foo"'),
        ('"Foo*"', 'fieldA like "Foo*"'),
        ('"F?o"', 'fieldA like "F?o"'),
        ('["Foo*", "Bar"]', 'fieldA like ("Foo*", "Bar")'),
    ],
)
def test_eql_cased(eql_backend: EqlBackend, value, expected):
    """|cased: == compares wildcards literally, like matches them case-sensitively."""
    rule = SigmaCollection.from_yaml(
        f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|cased: {value}
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [f"any where {expected}"]


def test_eql_cased_contains(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|cased|contains: Foo
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == ['any where fieldA like "*Foo*"']


def test_eql_cased_and_uncased_not_merged(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA|cased: Foo
                sel2:
                    fieldA: bar
                condition: sel1 or sel2
        """
    )
    assert eql_backend.convert(rule) == ['any where fieldA == "Foo" or fieldA:"bar"']


def test_eql_bool_value(eql_backend: EqlBackend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: true
                    fieldB: false
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == ["any where fieldA==true and fieldB==false"]


def test_eql_not_filter_null_and(eql_backend: EqlBackend):
    """Test for DSL output with embedded query string query."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                selection:
                    FieldA|endswith: 'valueA'
                filter_1:
                    FieldB: null
                filter_2:
                    FieldB: ''
                condition: selection and not filter_1 and not filter_2
        """
    )

    assert eql_backend.convert(rule) == [
        'any where FieldA:"*valueA" and ?FieldB != null and (not FieldB=="")'
    ]


def test_eql_filter_null_and(eql_backend: EqlBackend):
    """Test for DSL output with embedded query string query."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                selection:
                    FieldA|endswith: 'valueA'
                filter_1:
                    FieldB: null
                filter_2:
                    FieldB: ''
                condition: selection and filter_1 and not filter_2
        """
    )

    assert eql_backend.convert(rule) == [
        'any where FieldA:"*valueA" and (?FieldB == null) and (not FieldB=="")'
    ]


def test_eql_not_filter_null_or(eql_backend: EqlBackend):
    """Test for DSL output with embedded query string query."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                selection:
                    FieldA|endswith: 'valueA'
                filter_1:
                    FieldB: null
                filter_2:
                    FieldB: ''
                condition: selection and (not filter_1 or not filter_2)
        """
    )

    assert eql_backend.convert(rule) == [
        'any where FieldA:"*valueA" and (?FieldB != null or (not FieldB==""))'
    ]


def test_eql_filter_null_or(eql_backend: EqlBackend):
    """Test for DSL output with embedded query string query."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                selection:
                    FieldA|endswith: 'valueA'
                filter_1:
                    FieldB: null
                filter_2:
                    FieldB: ''
                condition: selection and (filter_1 or not filter_2)
        """
    )

    assert eql_backend.convert(rule) == [
        'any where FieldA:"*valueA" and ((?FieldB == null) or (not FieldB==""))'
    ]


def test_eql_filter_not_or_null(eql_backend: EqlBackend):
    """Test for DSL output with embedded query string query."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                selection:
                    FieldA|endswith: 'valueA'
                filter_1:
                    FieldB: null
                filter_2:
                    FieldB: ''
                condition: selection and not 1 of filter_*
        """
    )

    assert eql_backend.convert(rule) == [
        'any where FieldA:"*valueA" and (not ((?FieldB == null) or FieldB==""))'
    ]


def test_eql_filter_not(eql_backend: EqlBackend):
    """Test for DSL output with embedded query string query."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                filter:
                    Field: null
                condition: not filter
        """
    )

    assert eql_backend.convert(rule) == ["any where ?Field != null"]




@pytest.mark.parametrize(
    "modifier,expected",
    [
        ("", r's:"line1\nline2\ttab\rcr"'),
        ("|contains", r's:"*line1\nline2\ttab\rcr*"'),
        ("|cased", r's == "line1\nline2\ttab\rcr"'),
        ("|re", r's regex ".*(line1\nline2\ttab\rcr).*"'),
    ],
)
def test_eql_control_characters(eql_backend: EqlBackend, modifier, expected):
    """Line breaks and tabs are written as escape sequences, EQL rejects raw line breaks
    and a backslash before them."""
    rule = SigmaCollection.from_yaml(
        f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    s{modifier}: "line1\\nline2\\ttab\\rcr"
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [f"any where {expected}"]


def test_eql_angle_brackets(eql_backend: EqlBackend):
    """Test for DSL output with < or > in the values"""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                selection_cmd:
                    - OriginalFileName: 'Cmd.exe'
                    - Image|endswith: '\cmd.exe'
                selection_cli:
                    - CommandLine|contains: '<'
                    - CommandLine|contains: '>'
                condition: all of selection_*
        """
    )

    assert eql_backend.convert(rule) == [
        r'any where (OriginalFileName:"Cmd.exe" or Image:"*\\cmd.exe") and (CommandLine like~ ("*<*", "*>*"))'
    ]


def test_elasticsearch_eql_windash(eql_backend: EqlBackend):
    assert (
        eql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldname|windash:
                        - "-param-name"
                condition: sel
        """
            )
        )
        == [
            'any where fieldname like~ ("-param-name", "/param-name", "–param-name", "—param-name", "―param-name")'
        ]
    )


def test_elasticsearch_eql_windash_contains(eql_backend: EqlBackend):
    assert (
        eql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldname|windash|contains:
                        - "-param-name"
                condition: sel
        """
            )
        )
        == [
            'any where fieldname like~ ("*-param-name*", "*/param-name*", "*–param-name*", "*—param-name*", "*―param-name*")'
        ]
    )


def test_eql_keyword_quotes(eql_backend: EqlBackend):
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
                keywords:
                    - keywordA
                    - keywordB
                sel:
                    Field: 
                      - 1234
                      - 5678
                condition: sel and keywords
        """
    )
    # EQL has no full-text search; a bare string is no valid condition.
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Keyword"):
        eql_backend.convert(rule)


def test_elasticsearch_eqlapi(eql_backend: EqlBackend):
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
    assert eql_backend.convert(rule, output_format="eqlapi") == [
        {
            "query": "any where fieldA:\"valueA\" and fieldB:\"valueB\""
        }
    ]


def test_eql_keyword_quotes_eqlapi(eql_backend: EqlBackend):
    """Test for EQL API output with keyword quotes."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            id: c277adc0-f0c4-42e1-af9d-fab062992156
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                keywords:
                    - keywordA
                    - keywordB
                sel:
                    Field: 
                      - 1234
                      - 5678
                condition: sel and keywords
        """
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Keyword"):
        eql_backend.convert(rule, output_format="eqlapi")


@pytest.mark.parametrize("value", ["foo", "1234"])
def test_eql_keyword_rejected(eql_backend: EqlBackend, value):
    """Unbound strings and numbers are rejected, also with collect_errors."""
    rule = SigmaCollection.from_yaml(
        f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                keywords:
                    - {value}
                condition: keywords
        """
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Keyword"):
        eql_backend.convert(rule)
    backend = EqlBackend(collect_errors=True)
    assert backend.convert(rule) == []
    assert isinstance(backend.errors[0][1], SigmaFeatureNotSupportedByBackendError)


def test_eql_reference_query(eql_backend: EqlBackend):
    with pytest.raises(
        SigmaFeatureNotSupportedByBackendError,
        match="ES EQL backend can't handle field references.",
    ):
        eql_backend.convert(
            SigmaCollection.from_yaml(
                """
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|fieldref: somefield
                    condition: sel
            """
            )
        )


def test_eql_windash_reference_query(eql_backend: EqlBackend):
    """An expansion that can't be converted as in-expression is OR-linked value by
    value. A field reference inside it must raise the backend error instead of an
    AttributeError."""
    with pytest.raises(
        SigmaFeatureNotSupportedByBackendError,
        match="ES EQL backend can't handle field references.",
    ):
        eql_backend.convert(
            SigmaCollection.from_yaml(
                """
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|windash|fieldref: '-somefield'
                    condition: sel
            """
            )
        )


def test_elasticsearch_siemrule_eql(eql_backend: EqlBackend):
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
    result = eql_backend.convert(rule, output_format="siem_rule")
    assert result[0] == {
        "name": "SIGMA - Test",
        "tags": [],
        "consumer": "siem",
        "enabled": True,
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
            "riskScore": 21,
            "riskScoreMapping": [],
            "severity": "low",
            "severityMapping": [],
            "threat": [],
            "to": "now",
            "references": [],
            "version": 1,
            "exceptionsList": [],
            "relatedIntegrations": [],
            "requiredFields": [],
            "setup": "",
            "type": "eql",
            "language": "eql",
            "index": [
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
            "query": 'any where fieldA:"valueA" and fieldB:"valueB"',
            "filters": [],
        },
        "rule_type_id": "siem.eqlRule",
        "notify_when": "onActiveAlert",
        "actions": [],
    }


def test_elasticsearch_siemrule_eql_with_threatmodel(eql_backend: EqlBackend):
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
                - attack.command_and_control
                - attack.t1568
        """
    )
    result = eql_backend.convert(rule, output_format="siem_rule")
    assert result[0] == {
        "name": "SIGMA - Test",
        "tags": [],
        "consumer": "siem",
        "enabled": True,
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
            "riskScore": 21,
            "riskScoreMapping": [],
            "severity": "low",
            "severityMapping": [],
            "threat": [
                {
                    "tactic": {
                        "id": "TA0011",
                        "reference": "https://attack.mitre.org/tactics/TA0011",
                        "name": "Command And Control",
                    },
                    "framework": "MITRE ATT&CK",
                    "technique": [
                        {
                            "id": "T1568",
                            "reference": "https://attack.mitre.org/techniques/T1568",
                            "name": "Dynamic Resolution",
                            "subtechnique": [],
                        }
                    ],
                }
            ],
            "to": "now",
            "references": [],
            "version": 1,
            "exceptionsList": [],
            "relatedIntegrations": [],
            "requiredFields": [],
            "setup": "",
            "type": "eql",
            "language": "eql",
            "index": [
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
            "query": 'any where fieldA:"valueA" and fieldB:"valueB"',
            "filters": [],
        },
        "rule_type_id": "siem.eqlRule",
        "notify_when": "onActiveAlert",
        "actions": [],
    }


def test_elasticsearch_siemrule_eql_ndjson(eql_backend: EqlBackend):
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
    result = eql_backend.convert(rule, output_format="siem_rule_ndjson")
    assert result[0] == {
        "id": "c277adc0-f0c4-42e1-af9d-fab062992156",
        "name": "SIGMA - Test",
        "tags": [],
        "interval": "5m",
        "enabled": True,
        "description": "No description",
        "risk_score": 21,
        "severity": "low",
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
        "type": "eql",
        "language": "eql",
        "index": [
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
        "query": 'any where fieldA:"valueA" and fieldB:"valueB"',
        "filters": [],
        "throttle": "no_actions",
        "actions": [],
    }


def test_elasticsearch_siem_rule_output(eql_backend: EqlBackend):
    """Test for output format siem_rule."""
    # TODO: implement a test for the output format
    pass


def test_elasticsearch_siem_rule_ndjson_output(eql_backend: EqlBackend):
    """Test for output format siem_rule."""
    # TODO: implement a test for the output format
    pass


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
def test_elasticsearch_eql_siemrule_severity(
    eql_backend: EqlBackend, output_format, level, severity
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
    result = eql_backend.convert(rule, output_format=output_format)[0]
    params = result["params"] if output_format == "siem_rule" else result
    assert params["severity"] == severity
