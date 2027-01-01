import pytest

from sigma.backends.elasticsearch.elasticsearch_esql import ESQLBackend
from sigma.backends.elasticsearch.elasticsearch_eql import EqlBackend
from sigma.backends.elasticsearch.elasticsearch_lucene import LuceneBackend
from sigma.exceptions import SigmaValueError
from sigma.pipelines.elasticsearch.windows import ecs_windows, ecs_windows_elastic_defend, ecs_windows_old
from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule


def test_ecs_windows():
    assert (
        LuceneBackend(ecs_windows()).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                product: windows
                service: security
            detection:
                sel:
                    EventID: 123
                    Image: test.exe
                    TestField: test
                condition: sel
        """
            )
        )
        == [
            "winlog.channel:Security AND (event.code:123 AND process.executable:test.exe AND winlog.event_data.TestField:test)"
        ]
    )

def test_ecs_values_to_str():
    assert (
        ESQLBackend(ecs_windows()).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                product: windows
                service: security
            detection:
                sel:
                    EventID: 123
                    DestinationIp|cidr: 192.168.0.0/16
                    DestinationPort: 80
                condition: sel
        """
            )
        ) == [
            'from * metadata _id, _index, _version | where to_lower(`winlog.channel`)=="security" and `event.code`=="123" and cidr_match(`destination.ip`, "192.168.0.0/16") and `destination.port`==80'
        ]
    )

def test_ecs_network_direction_str_egress():
    assert (
        ESQLBackend(ecs_windows()).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: network_connection
                product: windows
            detection:
                sel:
                    Initiated: true
                condition: sel
        """
            )
        ) == [
            'from * metadata _id, _index, _version | where to_lower(`network.direction`)=="egress"'
        ]
    )

def test_ecs_network_direction_str_ingress():
    assert (
        ESQLBackend(ecs_windows()).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: network_connection
                product: windows
            detection:
                sel:
                    Initiated: false
                condition: sel
        """
            )
        ) == [
            'from * metadata _id, _index, _version | where to_lower(`network.direction`)=="ingress"'
        ]
    )


def test_ecs_windows_fields():
    rule = ecs_windows().apply(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                product: windows
                service: security
            detection:
                sel:
                    EventID: 123
                    Image: test.exe
                    TestField: test
                condition: sel
            fields:
                - EventID
                - TestField
        """
        )
    )
    assert rule.fields == ["event.code", "winlog.event_data.TestField"]


def test_ecs_windows_variable_mapping():
    assert (
        LuceneBackend(ecs_windows()).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    CommandLine: test
                    OriginalFileName: test.exe
                condition: sel
        """
            )
        )
        == ["process.command_line:test AND process.pe.original_file_name:test.exe"]
    )


def test_ecs_windows_old():
    assert (
        LuceneBackend(ecs_windows_old()).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                product: windows
                service: security
            detection:
                sel:
                    EventID: 123
                    Image: test.exe
                condition: sel
        """
            )
        )
        == ["winlog.channel:Security AND (event_id:123 AND event_data.Image:test.exe)"]
    )


def test_ecs_windows_other_logsource():
    assert (
        LuceneBackend(ecs_windows()).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                product: linux
                service: security
            detection:
                sel:
                    Image: test
                condition: sel
        """
            )
        )
        == ["Image:test"]
    )

def test_ecs_windows_eql_contains_expression_with_trailing_backslash_multivalue():
    eql_backend = EqlBackend(ecs_windows())
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                product: windows
            detection:
                sel:
                    Image|contains:
                    - 'valueA\'
                    - 'valueB'
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        r'any where process.executable like~ ("*valueA\\*", "*valueB*")'
    ]

def test_ecs_windows_null_value_handling():
    """regression test for https://github.com/SigmaHQ/pySigma-backend-elasticsearch/issues/173"""
    rule = SigmaCollection.from_yaml("""
        title: Test
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|endswith: svchost.exe
            filter:
                - ParentImage|endswith: rpcnet.exe
                - CommandLine: null
            condition: selection and not filter
    """)
    result = LuceneBackend(ecs_windows()).convert(rule)
    assert "SigmaNull" not in result[0]

def test_ecs_windows_eql_regex_conversion():
    """regression test for https://github.com/SigmaHQ/pySigma-backend-elasticsearch/issues/177"""
    eql_backend = EqlBackend(ecs_windows())
    rule = SigmaCollection.from_yaml("""
        title: min re
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            sel:
                CommandLine|re: 'foobar[0-9]{3}'
            condition: sel
    """)
    result = eql_backend.convert(rule)
    assert result == ['any where process.command_line regex ".*(foobar[0-9]{3}).*"']

def test_ecs_windows_lucene_regex_conversion():
    """regression test for https://github.com/SigmaHQ/pySigma-backend-elasticsearch/issues/177"""
    lucene_backend = LuceneBackend(ecs_windows())
    rule = SigmaCollection.from_yaml("""
        title: min re
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            sel:
                CommandLine|re: 'foobar[0-9]{3}'
            condition: sel
    """)
    result = lucene_backend.convert(rule)
    assert result == ["process.command_line:/.*(foobar[0-9]{3}).*/"]


def test_ecs_windows_elastic_defend_caseless_image():
    """ecs_windows_elastic_defend remaps process.executable to .caseless for Elastic Defend indices."""
    pipeline = ecs_windows() + ecs_windows_elastic_defend()
    assert (
        LuceneBackend(pipeline).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    Image|endswith: '\\powershell.exe'
                    ParentImage|endswith: '\\cmd.exe'
                    SourceImage|endswith: '\\notepad.exe'
                    Destination|endswith: '\\svchost.exe'
                    Application|endswith: '\\explorer.exe'
                    NewProcessName|endswith: '\\calc.exe'
                    ProcessName|endswith: '\\taskmgr.exe'
                    ParentProcessName|endswith: '\\system.exe'
                condition: sel
        """
            )
        )
        == [
            "process.executable.caseless:*\\\\powershell.exe AND process.parent.executable.caseless:*\\\\cmd.exe AND process.executable.caseless:*\\\\notepad.exe AND process.executable.caseless:*\\\\svchost.exe AND process.executable.caseless:*\\\\explorer.exe AND process.executable.caseless:*\\\\calc.exe AND process.executable.caseless:*\\\\taskmgr.exe AND process.parent.name.caseless:*\\\\system.exe"
        ]
    )


def test_ecs_windows_no_caseless_by_default():
    """ecs_windows alone does not produce .caseless fields (Winlogbeat compatibility)."""
    assert (
        LuceneBackend(ecs_windows()).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    Image|endswith: '\\powershell.exe'
                    ParentImage|endswith: '\\cmd.exe'
                condition: sel
        """
            )
        )
        == [
            "process.executable:*\\\\powershell.exe AND process.parent.executable:*\\\\cmd.exe"
        ]
    )


def test_ecs_windows_plus_elastic_defend_caseless_mapping():
    """Test that ecs_windows() + ecs_windows_elastic_defend() produces .caseless field mapping.
    
    This test verifies the combination of both pipelines correctly remaps process executable
    and name fields to their .caseless equivalents for Elastic Defend indices.
    """
    combined_pipeline = ecs_windows() + ecs_windows_elastic_defend()
    
    # Test all field variants that should be mapped to .caseless
    assert (
        LuceneBackend(combined_pipeline).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    Image: test.exe
                    ParentImage: parent.exe
                condition: sel
        """
            )
        )
        == [
            "process.executable.caseless:test.exe AND process.parent.executable.caseless:parent.exe"
        ]
    )


def test_ecs_windows_plus_elastic_defend_process_name():
    """Test that ecs_windows() + ecs_windows_elastic_defend() maps process.name to .caseless.
    
    This test verifies that ProcessName and ParentProcessName fields are properly
    mapped to their .caseless variants.
    """
    combined_pipeline = ecs_windows() + ecs_windows_elastic_defend()
    
    assert (
        LuceneBackend(combined_pipeline).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    ProcessName: notepad.exe
                    ParentProcessName: explorer.exe
                condition: sel
        """
            )
        )
        == [
            "process.executable.caseless:notepad.exe AND process.parent.name.caseless:explorer.exe"
        ]
    )


def test_ecs_windows_plus_elastic_defend_ecs_field_names():
    """Rules that already use ECS field names are remapped to .caseless as well, except
    process.name, which ecs_windows_elastic_defend leaves unchanged."""
    combined_pipeline = ecs_windows() + ecs_windows_elastic_defend()

    assert (
        LuceneBackend(combined_pipeline).convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    process.executable: test.exe
                    process.parent.executable: parent.exe
                    process.parent.name: parent.exe
                    process.name: test.exe
                condition: sel
        """
            )
        )
        == [
            "process.executable.caseless:test.exe AND process.parent.executable.caseless:parent.exe AND process.parent.name.caseless:parent.exe AND process.name:test.exe"
        ]
    )


def test_ecs_windows_process_hashes():
    """regression test for https://github.com/SigmaHQ/pySigma-backend-elasticsearch/issues/252"""
    assert LuceneBackend(ecs_windows()).convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Hashes|contains:
                        - 'IMPHASH=BCCA3C247B619DCD13C8CDFF5F123932'
                        - 'SHA256=ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789'
                condition: sel
        """
        )
    ) == [
        "process.pe.imphash:bcca3c247b619dcd13c8cdff5f123932 OR process.hash.sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    ]


@pytest.mark.parametrize("category", ["create_stream_hash", "image_load", "driver_load"])
def test_ecs_windows_file_hashes(category):
    assert LuceneBackend(ecs_windows()).convert(
        SigmaCollection.from_yaml(
            f"""
            title: Test
            status: test
            logsource:
                product: windows
                category: {category}
            detection:
                sel:
                    Hash|contains:
                        - 'SHA1=ABCDEF0123456789ABCDEF0123456789ABCDEF01'
                        - 'IMPHASH=BCCA3C247B619DCD13C8CDFF5F123932'
                condition: sel
        """
        )
    ) == [
        "file.hash.sha1:abcdef0123456789abcdef0123456789abcdef01 OR file.pe.imphash:bcca3c247b619dcd13c8cdff5f123932"
    ]


def test_ecs_windows_hashes_presence():
    """``Hash|contains: 'IMPHASH='`` becomes a wildcard on the per-algorithm field."""
    assert LuceneBackend(ecs_windows()).convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                product: windows
                category: create_stream_hash
            detection:
                sel:
                    Hash|contains: 'IMPHASH='
                condition: sel
        """
        )
    ) == ["file.pe.imphash:*"]


@pytest.mark.parametrize(
    "hashes",
    [
        "'[a-f0-9]{64}'",
        "'SHA256=ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789,MD5=ABCDEF0123456789ABCDEF0123456789'",
    ],
)
def test_ecs_windows_invalid_hashes_raise(hashes):
    with pytest.raises(SigmaValueError):
        LuceneBackend(ecs_windows()).convert(
            SigmaCollection.from_yaml(
                f"""
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Hashes|contains: {hashes}
                condition: sel
        """
            )
        )


def test_ecs_windows_eql_value_lists():
    """Event IDs are converted to strings and keep the list form; ports stay numbers."""
    eql_backend = EqlBackend(ecs_windows())
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                product: windows
                category: network_connection
            detection:
                sel:
                    EventID:
                        - 3
                        - 5156
                    DestinationPort:
                        - 80
                        - 443
                condition: sel
        """
    )
    assert eql_backend.convert(rule) == [
        'any where (event.code like~ ("3", "5156")) and (destination.port==80 or destination.port==443)'
    ]


@pytest.mark.parametrize("category", ["registry_set", "registry_event"])
@pytest.mark.parametrize(
    "details,expected",
    [
        ("Details: 'DWORD (0x00000001)'", "registry.data.strings:1"),
        ("Details: 'DWORD (0x0000FFFF)'", "registry.data.strings:65535"),
        ("Details|endswith: 'DWORD (0x00000000)'", "registry.data.strings:0"),
        ("Details|contains: 'DWORD (0x00000002)'", "registry.data.strings:2"),
    ],
)
def test_ecs_windows_registry_dword(category, details, expected):
    """Sysmon ``DWORD (0x...)`` values become the decimal string that Winlogbeat stores."""
    assert LuceneBackend(ecs_windows()).convert(
        SigmaCollection.from_yaml(
            f"""
            title: Test
            status: test
            logsource:
                product: windows
                category: {category}
            detection:
                sel:
                    {details}
                condition: sel
        """
        )
    ) == [expected]


@pytest.mark.parametrize(
    "details,expected",
    [
        ("Details|startswith: 'DWORD (0x0000000'", "registry.data.strings:DWORD\\ \\(0x0000000*"),
        ("Details: 'QWORD (0x00000000-0x00000001)'", 'registry.data.strings:"QWORD \\(0x00000000\\-0x00000001\\)"'),
        ("Details: 'C:\\\\test.exe'", "registry.data.strings:C\\:\\\\test.exe"),
    ],
)
def test_ecs_windows_registry_dword_unchanged(details, expected):
    """Partial DWORD values, QWORDs and other values are kept as they are."""
    assert LuceneBackend(ecs_windows()).convert(
        SigmaCollection.from_yaml(
            f"""
            title: Test
            status: test
            logsource:
                product: windows
                category: registry_set
            detection:
                sel:
                    {details}
                condition: sel
        """
        )
    ) == [expected]


def test_ecs_windows_registry_dword_other_category():
    """The conversion only applies to registry rules."""
    assert LuceneBackend(ecs_windows()).convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Details: 'DWORD (0x00000001)'
                condition: sel
        """
        )
    ) == ['registry.data.strings:"DWORD \\(0x00000001\\)"']


@pytest.mark.parametrize("category", ["image_load", "driver_load"])
@pytest.mark.parametrize(
    "value, expected", [("'true'", "true"), ("'false'", "false"), ("true", "true"), ("false", "false")]
)
@pytest.mark.parametrize(
    "backend, query",
    [
        (LuceneBackend, "winlog.event_data.Signed:{}"),
        (EqlBackend, 'any where winlog.event_data.Signed:"{}"'),
        (
            ESQLBackend,
            'from * metadata _id, _index, _version | where to_lower(`winlog.event_data.Signed`)=="{}"',
        ),
    ],
)
def test_ecs_windows_signed(category, value, expected, backend, query):
    """Winlogbeat and the Windows integration keep Signed as a string in winlog.event_data."""
    assert backend(ecs_windows()).convert(
        SigmaCollection.from_yaml(
            f"""
            title: Test
            status: test
            logsource:
                product: windows
                category: {category}
            detection:
                sel:
                    Signed: {value}
                condition: sel
        """
        )
    ) == [query.format(expected)]


@pytest.mark.parametrize("category", ["image_load", "driver_load"])
@pytest.mark.parametrize("backend", [LuceneBackend, EqlBackend, ESQLBackend])
@pytest.mark.parametrize(
    "values, quoted",
    [
        ("[false, '-']", "['false', '-']"),
        ("[true, false]", "['true', 'false']"),
        ("[false, null]", "['false', null]"),
    ],
)
def test_ecs_windows_signed_mixed_list(category, backend, values, quoted):
    """Booleans in a list with other values give the same query as the quoted strings."""

    def convert(value):
        return backend(ecs_windows()).convert(
            SigmaCollection.from_yaml(
                f"""
                title: Test
                status: test
                logsource:
                    product: windows
                    category: {category}
                detection:
                    sel:
                        Signed: {value}
                    condition: sel
            """
            )
        )

    assert convert(values) == convert(quoted)


def test_ecs_windows_signed_missing():
    """Rules check for events without a signature state with null and a list of empty values."""
    assert LuceneBackend(ecs_windows()).convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                product: windows
                category: image_load
            detection:
                filter_null:
                    Signed: null
                filter_empty:
                    Signed:
                        - ''
                        - '-'
                condition: 1 of filter_*
        """
        )
    ) == ['(NOT _exists_:winlog.event_data.Signed) OR (winlog.event_data.Signed:("" OR \\-))']
