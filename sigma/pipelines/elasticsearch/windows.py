from dataclasses import dataclass, field
import re
from typing import ClassVar

from sigma.exceptions import SigmaValueError
from sigma.pipelines.common import generate_windows_logsource_items
from sigma.processing.condition_expressions import parse_condition_expression
from sigma.processing.transformations import (
    AddConditionTransformation,
    ChangeLogsourceTransformation,
    FieldMappingTransformation,
    AddFieldnamePrefixTransformation,
    ConvertTypeTransformation,
    SetValueTransformation,
    HashesFieldsDetectionItemTransformation,
)
from sigma.processing.transformations.values import StringValueTransformation
from sigma.processing.conditions import (
    LogsourceCondition,
    IncludeFieldCondition,
    FieldNameProcessingItemAppliedCondition,
    MatchValueCondition,
    MatchStringCondition,
    IsNullCondition,
    RuleProcessingItemAppliedCondition,
)
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.types import SigmaString, SigmaType, SpecialChars

ecs_windows_variable_mappings = {
    "FileVersion": (
        ("category", "process_creation", "process.pe.file_version"),
        ("category", "image_load", "file.pe.file_version"),
    ),
    "Description": (
        ("category", "process_creation", "process.pe.description"),
        ("category", "image_load", "file.pe.description"),
        ("category", "sysmon_error", "winlog.event_data.Description"),
    ),
    "Product": (
        ("category", "process_creation", "process.pe.product"),
        ("category", "image_load", "file.pe.product"),
    ),
    "Company": (
        ("category", "process_creation", "process.pe.company"),
        ("category", "image_load", "file.pe.company"),
    ),
    "OriginalFileName": (
        ("category", "process_creation", "process.pe.original_file_name"),
        ("category", "image_load", "file.pe.original_file_name"),
    ),
    "CommandLine": (
        ("category", "process_creation", "process.command_line"),
        ("service", "security", "process.command_line"),
        ("service", "powershell-classic", "powershell.command.value"),
    ),
    "Protocol": (("category", "network_connection", "network.transport"),),
    "Initiated": (("category", "network_connection", "network.direction"),),
    "Signature": (
        ("category", "driver_load", "file.code_signature.subject_name"),
        ("category", "image_load", "file.code_signature.subject_name"),
    ),
    "EngineVersion": (("service", "powershell-classic", "powershell.engine.version"),),
    "HostVersion": (
        ("service", "powershell-classic", "powershell.process.executable_version"),
    ),
    "SubjectLogonId": (("service", "security", "winlog.logon.id"),),
    "ServiceName": (("service", "security", "service.name"),),
    "SubjectDomainName": (("service", "security", "user.domain"),),
    "SubjectUserName": (("service", "security", "user.name"),),
    "SubjectUserSid": (("service", "security", "user.id"),),
    "TargetLogonId": (("service", "security", "winlog.logon.id"),),
}


@dataclass
class EcsWindowsHashesTransformation(HashesFieldsDetectionItemTransformation):
    """Convert Sysmon ``Hashes``/``Hash`` values (``ALGO=digest``) into the ECS hash fields that
    Winlogbeat and the Elastic Windows integration write, instead of the raw
    ``winlog.event_data.*`` fields that their ingest pipelines remove.

    ``field_prefix`` is ``process.hash.`` for process events and ``file.hash.`` for file, image
    and driver events. IMPHASH is routed to the matching ``.pe.imphash`` field. Field names and
    digests are lowercased because the ingest pipelines do the same. ``ALGO=`` without a digest
    (a presence check) becomes a wildcard; any other value that is not a single ``ALGO=digest``
    token raises instead of producing a query that cannot match.
    """

    valid_hash_algos: list[str] = field(
        default_factory=lambda: ["MD5", "SHA1", "SHA256", "SHA512", "IMPHASH"]
    )
    field_prefix: str = ""
    hash_algo_lengths: ClassVar[dict[str, int]] = {
        "MD5": 32,
        "SHA1": 40,
        "SHA256": 64,
        "SHA512": 128,
        "IMPHASH": 32,
    }

    def _extract_hash_algo_and_value(self, value: str) -> tuple[str, str]:
        hash_algo, hash_value = super()._extract_hash_algo_and_value(value)
        return hash_algo, hash_value.lower()

    def _get_field_name(self, hash_algo: str) -> str:
        if hash_algo == "IMPHASH":
            return f"{self.field_prefix.removesuffix('hash.')}pe.imphash"
        return f"{self.field_prefix}{hash_algo.lower()}"

    def _parse_hash_values(self, values: list[SigmaString]) -> dict[str, list[str]]:
        algo_dict: dict[str, list[str]] = {}
        for value in values:
            hash_algo, hash_value = self._extract_hash_algo_and_value(value.to_plain())
            if not hash_algo:
                raise SigmaValueError(
                    f"Value '{value.to_plain()}' of the Hashes field cannot be mapped to an ECS "
                    f"hash field: expected a single '<ALGO>=<digest>' token with one of "
                    f"{', '.join(self.valid_hash_algos)}."
                )
            if not hash_value:
                # "ALGO=" without a digest, as used by rules that only check that the hash is
                # present, becomes a wildcard on the per-algorithm field.
                hash_value = "*"
            else:
                expected_length = self.hash_algo_lengths.get(hash_algo)
                if expected_length is not None and len(hash_value) != expected_length:
                    raise SigmaValueError(
                        f"Value '{value.to_plain()}' of the Hashes field is not a complete "
                        f"{hash_algo} digest: expected {expected_length} hex characters, got "
                        f"{len(hash_value)}."
                    )
            algo_dict.setdefault(self._get_field_name(hash_algo), []).append(hash_value)
        return algo_dict


def ecs_windows_hashes_items() -> list[ProcessingItem]:
    """Processing items that map Sysmon ``Hashes``/``Hash`` to ECS hash fields per log source.

    Winlogbeat and the Elastic Windows integration store process hashes under ``process.hash.*``
    / ``process.pe.imphash`` and file, image and driver hashes under ``file.hash.*`` /
    ``file.pe.imphash``.
    """
    process_categories = ("process_creation",)
    file_categories = (
        "create_stream_hash",
        "driver_load",
        "file_change",
        "file_delete",
        "file_event",
        "file_rename",
        "image_load",
    )
    return [
        ProcessingItem(
            identifier=f"ecs_windows_hashes_{target}_{category}",
            transformation=EcsWindowsHashesTransformation(field_prefix=prefix),
            rule_conditions=[
                LogsourceCondition(category=category, product="windows")
            ],
        )
        for target, categories, prefix in (
            ("process", process_categories, "process.hash."),
            ("file", file_categories, "file.hash."),
        )
        for category in categories
    ]


@dataclass
class EcsWindowsRegistryDwordTransformation(StringValueTransformation):
    """Convert a Sysmon registry ``Details`` value of the form ``DWORD (0xHHHHHHHH)`` into the
    decimal string that the Winlogbeat (from version 8.3) and Elastic Windows integration ingest
    pipelines write to ``registry.data.strings``.

    Leading and trailing ``*`` wildcards (``contains``/``endswith``/``startswith``) are dropped
    when the rest is a complete DWORD value, because the pipelines store the whole value. Values
    with other wildcards and QWORD values are left unchanged: the pipelines compute QWORDs in a
    way that cannot be reproduced reliably.
    """

    dword_re: ClassVar[re.Pattern] = re.compile(
        r"^\s*DWORD\s*\(\s*0x([0-9a-f]{1,8})\s*\)\s*$", re.IGNORECASE
    )

    def apply_string_value(self, field: str | None, val: SigmaString) -> SigmaType | None:
        parts = list(val.s)
        while parts and parts[0] == SpecialChars.WILDCARD_MULTI:
            parts.pop(0)
        while parts and parts[-1] == SpecialChars.WILDCARD_MULTI:
            parts.pop()
        if len(parts) != 1 or not isinstance(parts[0], str):
            return None
        match = self.dword_re.match(parts[0])
        if match is None:
            return None
        return SigmaString(str(int(match.group(1), 16)))


def ecs_windows_registry_dword_items() -> list[ProcessingItem]:
    """Processing items that convert Sysmon registry DWORD values in ``Details`` to the decimal
    strings stored in ``registry.data.strings``."""
    return [
        ProcessingItem(
            identifier=f"ecs_windows_registry_dword_{category}",
            transformation=EcsWindowsRegistryDwordTransformation(),
            field_name_conditions=[IncludeFieldCondition(fields=["Details"])],
            rule_conditions=[LogsourceCondition(category=category, product="windows")],
        )
        for category in ("registry_event", "registry_set")
    ]


# Same PowerShell categories as windows_generic_category_channel_mapping in
# pySigma-pipeline-windows. Copied so ecs_windows can expand them without a
# runtime dependency on that package.
ecs_windows_generic_category_channel_mapping = {
    "ps_module": {"service": "powershell", "EventID": 4103},
    "ps_script": {"service": "powershell", "EventID": 4104},
    "ps_classic_start": {"service": "powershell-classic", "EventID": 400},
    "ps_classic_provider_start": {"service": "powershell-classic", "EventID": 600},
    "ps_classic_script": {"service": "powershell-classic", "EventID": 800},
}


def ecs_windows_generic_category_items() -> list[ProcessingItem]:
    """Expand category-only PowerShell rules to EventID and the matching service.

    windows-logsources does the same expansion. Skip it when that pipeline already
    added the category EventID, otherwise stacking both pipelines duplicates event.code.
    """
    return [
        processing_item
        for category_name, info in ecs_windows_generic_category_channel_mapping.items()
        for processing_item in (
            ProcessingItem(
                identifier=f"ecs_windows_{category_name}_eventid",
                transformation=AddConditionTransformation({"EventID": info["EventID"]}),
                rule_conditions={
                    "logsource": LogsourceCondition(
                        category=category_name,
                        product="windows",
                    ),
                    "windows_logsources": RuleProcessingItemAppliedCondition(
                        f"windows_{category_name}_channel"
                    ),
                },
                rule_condition_expression=parse_condition_expression(
                    "logsource and not windows_logsources"
                ),
            ),
            ProcessingItem(
                identifier=f"ecs_windows_{category_name}_logsource",
                transformation=ChangeLogsourceTransformation(
                    product="windows",
                    service=info["service"],
                    category=category_name,
                ),
                rule_conditions={
                    "logsource": LogsourceCondition(
                        category=category_name,
                        product="windows",
                    ),
                    "windows_logsources": RuleProcessingItemAppliedCondition(
                        f"windows_{category_name}_channel"
                    ),
                },
                rule_condition_expression=parse_condition_expression(
                    "logsource and not windows_logsources"
                ),
            ),
        )
    ]


def ecs_windows_logsource_items() -> list[ProcessingItem]:
    """Add winlog.channel from the Sigma service, unless windows-logsources already did.

    That pipeline writes Channel and keeps the same windows_logsource_{service}
    identifier. ecs_windows later maps Channel to winlog.channel, so adding the
    ECS channel again produces the duplicate clause in issue #45.
    """
    items = []
    for item in generate_windows_logsource_items("winlog.channel", "{source}"):
        items.append(
            ProcessingItem(
                identifier=item.identifier,
                transformation=item.transformation,
                rule_conditions={
                    "logsource": item.rule_conditions[0],
                    "windows_logsources": RuleProcessingItemAppliedCondition(
                        item.identifier
                    ),
                },
                rule_condition_expression=parse_condition_expression(
                    "logsource and not windows_logsources"
                ),
            )
        )
    return items


def ecs_windows() -> ProcessingPipeline:
    return ProcessingPipeline(
        name="Elastic Common Schema (ECS) Windows log mappings from Winlogbeat from version 7",
        priority=20,
        allowed_backends=("elasticsearch", "eql", "esql", "lucene", "opensearch"),
        items=ecs_windows_generic_category_items()
        + ecs_windows_logsource_items()
        + ecs_windows_hashes_items()
        + ecs_windows_registry_dword_items()
        + [  # Variable field mapping depending on category/service
            ProcessingItem(
                identifier=f"elasticsearch_windows-{field}-{logsrc_field}-{logsrc}",
                transformation=FieldMappingTransformation({field: mapped}),
                rule_conditions=[
                    LogsourceCondition(
                        **{
                            "product": "windows",
                            logsrc_field: logsrc,
                        }
                    ),
                ],
            )
            for field, mappings in ecs_windows_variable_mappings.items()
            for (logsrc_field, logsrc, mapped) in mappings
        ]
        + [
            ProcessingItem(  # Field mappings
                identifier="ecs_windows_field_mapping",
                transformation=FieldMappingTransformation(
                    {
                        "EventID": "event.code",
                        "Channel": "winlog.channel",
                        "Provider_Name": "winlog.provider_name",
                        "ComputerName": "winlog.computer_name",
                        "FileName": "file.path",
                        "ProcessGuid": "process.entity_id",
                        "ProcessId": "process.pid",
                        "Image": "process.executable",
                        "CurrentDirectory": "process.working_directory",
                        "ParentProcessGuid": "process.parent.entity_id",
                        "ParentProcessId": "process.parent.pid",
                        "ParentImage": "process.parent.executable",
                        "ParentCommandLine": "process.parent.command_line",
                        "TargetFilename": "file.path",
                        "SourceIp": "source.ip",
                        "SourceHostname": "source.domain",
                        "SourcePort": "source.port",
                        "DestinationIp": "destination.ip",
                        "DestinationHostname": "destination.domain",
                        "DestinationPort": "destination.port",
                        "DestinationPortName": "network.protocol",
                        "ImageLoaded": "file.path",
                        "Signed": "file.code_signature.signed",
                        "SignatureStatus": "file.code_signature.status",
                        "Imphash": "file.pe.imphash",
                        "SourceProcessGuid": "process.entity_id",
                        "SourceProcessId": "process.pid",
                        "SourceImage": "process.executable",
                        "Device": "file.path",
                        "SourceThreadId": "process.thread.id",
                        "TargetObject": "registry.path",
                        "Details": "registry.data.strings",
                        "PipeName": "file.name",
                        "Destination": "process.executable",
                        "QueryName": "dns.question.name",
                        "QueryStatus": "sysmon.dns.status",
                        "IsExecutable": "sysmon.file.is_executable",
                        "Archived": "sysmon.file.archived",
                        "CommandName": "powershell.command.name",
                        "CommandPath": "powershell.command.path",
                        "CommandType": "powershell.command.type",
                        "HostApplication": "process.command_line",
                        "HostId": "process.entity_id",
                        "HostName": "process.title",
                        "NewEngineState": "powershell.engine.new_state",
                        "PipelineId": "powershell.pipeline_id",
                        "PreviousEngineState": "powershell.engine.previous_state",
                        "RunspaceId": "powershell.runspace_id",
                        "ScriptName": "file.path",
                        "SequenceNumber": "event.sequence",
                        "NewProviderState": "powershell.provider.new_state",
                        "ProviderName": "powershell.provider.name",
                        "MessageNumber": "powershell.sequence",
                        "MessageTotal": "powershell.total",
                        "ScriptBlockText": "powershell.file.script_block_text",
                        "ScriptBlockId": "powershell.file.script_block_id",
                        "AccountDomain": "user.domain",
                        "AccountName": "user.name",
                        "Application": "process.executable",
                        "ClientAddress": "source.ip",
                        "ClientName": "source.domain",
                        "DestAddress": "destination.ip",
                        "DestPort": "destination.port",
                        "IpAddress": "source.ip",
                        "IpPort": "source.port",
                        "NewProcessId": "process.pid",
                        "NewProcessName": "process.executable",
                        "ParentProcessName": "process.parent.name",
                        "ProcessName": "process.executable",
                        "SourceAddress": "source.ip",
                        "TargetDomainName": "user.domain",
                        "User": "user.name",
                        "WorkstationName": "source.domain",
                        "Payload": "powershell.file.script_block_text",
                    }
                ),
                rule_conditions=[LogsourceCondition(product="windows")],
            ),
            ProcessingItem(  # Prepend each field that was not processed by previous field mapping transformation with "winlog.event_data."
                identifier="ecs_windows_winlog_eventdata_prefix",
                transformation=AddFieldnamePrefixTransformation("winlog.event_data."),
                field_name_conditions=[
                    FieldNameProcessingItemAppliedCondition(
                        "ecs_windows_field_mapping"
                    ),
                    IncludeFieldCondition(fields=["\\w+\\."], mode="re"),
                ],
                field_name_condition_negation=True,
                field_name_condition_linking=any,
                rule_conditions=[LogsourceCondition(product="windows")],
            ),
            ProcessingItem(
                identifier="network_direction_egress",
                transformation=SetValueTransformation(value="egress"),
                field_name_conditions=[
                    IncludeFieldCondition(fields=["network.direction"]),
                ],
                detection_item_conditions=[
                    MatchValueCondition(value=True, cond="all"),
                    MatchStringCondition(pattern=r"(?i)^true$", cond="all"),
                ],
                detection_item_condition_linking=any,
            ),
            ProcessingItem(
                identifier="network_direction_ingress",
                transformation=SetValueTransformation(value="ingress"),
                field_name_conditions=[
                    IncludeFieldCondition(fields=["network.direction"]),
                ],
                detection_item_conditions=[
                    MatchValueCondition(value=False, cond="all"),
                    MatchStringCondition(pattern=r"(?i)^false$", cond="all"),
                ],
                detection_item_condition_linking=any,
            ),
            ProcessingItem(
                identifier="values_to_str",
                transformation=ConvertTypeTransformation(target_type="str"),
                rule_conditions=[LogsourceCondition(product="windows")],
                field_name_conditions=[
                    IncludeFieldCondition(fields=[
                        "destination.port",
                        "source.port",
                        "process.parent.pid",
                        "process.pid",
                        "destination.ip",
                        "source.ip",
                    ])
                ],
                field_name_condition_negation=True,
            ),
        ],
    )


def ecs_windows_elastic_defend() -> ProcessingPipeline:
    """Add-on pipeline for Elastic Defend indices that remaps the ECS fields produced by
    ecs_windows for process executables and parent process names to their .caseless
    subfields for case-insensitive matching.

    Only Elastic Defend defines .caseless on all of these fields. Winlogbeat defines none
    of them and the Windows integration lacks them on process.parent.executable and
    process.parent.name, so use ecs_windows alone for those.

    The remapping also applies to rules that already use these ECS field names directly."""
    return ProcessingPipeline(
        name="Elastic Defend .caseless field remapping for ECS Windows pipelines",
        priority=21,
        allowed_backends=("elasticsearch", "eql", "esql", "lucene", "opensearch"),
        items=[
            ProcessingItem(
                identifier="ecs_windows_elastic_defend_caseless_mapping",
                transformation=FieldMappingTransformation(
                    {
                        "process.executable": "process.executable.caseless",
                        "process.parent.executable": "process.parent.executable.caseless",
                        "process.parent.name": "process.parent.name.caseless",
                    }
                ),
                rule_conditions=[LogsourceCondition(product="windows")],
            ),
        ],
    )


def ecs_windows_old() -> ProcessingPipeline:
    return ProcessingPipeline(
        name="Elastic Common Schema (ECS) Windows log mappings from Winlogbeat up to version 6",
        priority=20,
        allowed_backends=("elasticsearch", "eql", "esql", "lucene", "opensearch"),
        items=ecs_windows_generic_category_items()
        + ecs_windows_logsource_items()
        + [
            ProcessingItem(  # Field mappings
                identifier="ecs_windows_field_mapping",
                transformation=FieldMappingTransformation(
                    {
                        "EventID": "event_id",
                        "Channel": "winlog.channel",
                    }
                ),
                rule_conditions=[LogsourceCondition(product="windows")],
            ),
            ProcessingItem(  # Prepend each field that was not processed by previous field mapping transformation with "winlog.event_data."
                identifier="ecs_windows_eventdata_prefix",
                transformation=AddFieldnamePrefixTransformation("event_data."),
                field_name_conditions=[
                    FieldNameProcessingItemAppliedCondition(
                        "ecs_windows_field_mapping"
                    ),
                    IncludeFieldCondition(fields=["\\w+\\."], mode="re"),
                ],
                field_name_condition_negation=True,
                field_name_condition_linking=any,
                rule_conditions=[LogsourceCondition(product="windows")],
            ),
        ],
    )
