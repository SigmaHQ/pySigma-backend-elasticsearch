"""ATT&CK threat model of the Elastic Security rule formats."""

import pytest
from sigma.collection import SigmaCollection
from sigma.data import mitre_attack
from sigma.rule import SigmaRuleTag

from sigma.backends.elasticsearch import EqlBackend, ESQLBackend, LuceneBackend
from sigma.backends.elasticsearch.attack import attack_threat_model

TACTICS = {
    "TA0002": "execution",
    "TA0003": "persistence",
    "TA0005": "stealth",
    "TA0011": "command-and-control",
}
TECHNIQUES = {
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "PowerShell",
    "T1059.003": "Windows Command Shell",
    "T1027": "Obfuscated Files or Information",
    "T1053": "Scheduled Task/Job",
    "T1071": "Application Layer Protocol",
}
MAPPING = {
    "T1059": ["execution"],
    "T1059.001": ["execution"],
    "T1059.003": ["execution"],
    "T1027": ["stealth"],
    "T1053": ["execution", "persistence"],
    "T1071": ["command-and-control"],
}


@pytest.fixture(name="attack_data")
def fixture_attack_data(monkeypatch):
    """Small ATT&CK data set, so the tests don't download the MITRE data."""
    # setitem instead of setattr: getattr() would trigger the lazy download of the module.
    monkeypatch.setitem(vars(mitre_attack), "mitre_attack_tactics", TACTICS)
    monkeypatch.setitem(vars(mitre_attack), "mitre_attack_techniques", TECHNIQUES)
    monkeypatch.setitem(
        vars(mitre_attack), "mitre_attack_techniques_tactics_mapping", MAPPING
    )


@pytest.fixture(name="no_attack_data")
def fixture_no_attack_data(monkeypatch):
    def fail():
        raise AssertionError("ATT&CK data must not be loaded")

    monkeypatch.setattr(mitre_attack, "_get_cached_data", fail)


def tags(*names):
    return [SigmaRuleTag.from_str(name) for name in names]


def tactic(tactic_id, name):
    return {
        "id": tactic_id,
        "reference": f"https://attack.mitre.org/tactics/{tactic_id}",
        "name": name,
    }


def technique(technique_id, *subtechniques):
    return {
        "id": technique_id,
        "reference": f"https://attack.mitre.org/techniques/{technique_id}",
        "name": TECHNIQUES[technique_id],
        "subtechnique": [
            {
                "id": sub,
                "reference": f"https://attack.mitre.org/techniques/{sub.replace('.', '/')}",
                "name": TECHNIQUES[sub],
            }
            for sub in subtechniques
        ],
    }


def threat(tactic_entry, *techniques):
    return {
        "tactic": tactic_entry,
        "framework": "MITRE ATT&CK",
        "technique": list(techniques),
    }


@pytest.mark.parametrize(
    "rule_tags",
    [
        [],
        ["attack.execution"],
        ["attack.t1059"],
        ["attack.t1059", "attack.t1027"],
        ["attack.execution", "attack.persistence"],
        ["car.2016-04-005", "cve.2021-44228"],
    ],
)
def test_attack_data_not_loaded_without_tactic_and_technique(no_attack_data, rule_tags):
    assert attack_threat_model(tags(*rule_tags)) == []


def test_pairing_from_attack_data_not_tag_order(attack_data):
    # zip() paired execution with T1027 and stealth with T1059.001 here.
    assert attack_threat_model(
        tags("attack.execution", "attack.stealth", "attack.t1027", "attack.t1059.001")
    ) == [
        threat(tactic("TA0002", "Execution"), technique("T1059", "T1059.001")),
        threat(tactic("TA0005", "Stealth"), technique("T1027")),
    ]


def test_unequal_number_of_tactics_and_techniques(attack_data):
    # zip() dropped T1059.003 and T1027.
    assert attack_threat_model(
        tags(
            "attack.execution",
            "attack.t1059.001",
            "attack.t1059.003",
            "attack.t1027",
            "attack.stealth",
        )
    ) == [
        threat(
            tactic("TA0002", "Execution"),
            technique("T1059", "T1059.001", "T1059.003"),
        ),
        threat(tactic("TA0005", "Stealth"), technique("T1027")),
    ]


def test_technique_under_several_tactics(attack_data):
    assert attack_threat_model(
        tags("attack.execution", "attack.persistence", "attack.t1053")
    ) == [
        threat(tactic("TA0002", "Execution"), technique("T1053")),
        threat(tactic("TA0003", "Persistence"), technique("T1053")),
    ]


def test_technique_and_subtechnique_merged(attack_data):
    assert attack_threat_model(
        tags("attack.execution", "attack.t1059", "attack.t1059.001")
    ) == [threat(tactic("TA0002", "Execution"), technique("T1059", "T1059.001"))]


def test_group_and_software_tags_are_no_tactics(attack_data):
    # zip() paired the group tag g0016 with T1071 as tactic.
    assert attack_threat_model(
        tags(
            "attack.g0016", "attack.s0002", "attack.command_and_control", "attack.t1071"
        )
    ) == [threat(tactic("TA0011", "Command And Control"), technique("T1071"))]


def test_unknown_ids_and_tactics_without_technique_skipped(attack_data):
    assert attack_threat_model(
        tags("attack.execution", "attack.persistence", "attack.t9999", "attack.t1059")
    ) == [threat(tactic("TA0002", "Execution"), technique("T1059"))]


RULE = """
title: Test
id: c277adc0-f0c4-42e1-af9d-fab062992156
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        fieldA: valueA
    condition: sel
tags:
    - attack.stealth
    - attack.execution
    - attack.t1059.001
    - attack.t1027
    - detection.threat-hunting
"""


@pytest.mark.parametrize("backend", [LuceneBackend, EqlBackend, ESQLBackend])
@pytest.mark.parametrize("output_format", ["siem_rule", "siem_rule_ndjson"])
def test_backend_threat_model(attack_data, backend, output_format):
    result = backend().convert(SigmaCollection.from_yaml(RULE), output_format)[0]
    if output_format == "siem_rule":
        result = result["params"]
    assert result["threat"] == [
        threat(tactic("TA0005", "Stealth"), technique("T1027")),
        threat(tactic("TA0002", "Execution"), technique("T1059", "T1059.001")),
    ]


@pytest.mark.parametrize("backend", [LuceneBackend, EqlBackend, ESQLBackend])
def test_backend_without_attack_tags_needs_no_attack_data(no_attack_data, backend):
    rule = SigmaCollection.from_yaml(RULE.split("tags:")[0])
    assert backend().convert(rule, "siem_rule_ndjson")[0]["threat"] == []
