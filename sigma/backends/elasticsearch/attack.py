"""MITRE ATT&CK threat model for Elastic Security rules, shared by the Lucene, EQL and ES|QL backends."""

import re
from typing import Dict, List

from sigma.rule import SigmaRuleTag

# attack.t1059 and attack.t1059.001. Other ATT&CK tags are either tactics (attack.execution) or
# refer to groups (attack.g0001), software (attack.s0001) and similar objects.
technique_tag_pattern = re.compile(r"^t\d{4}(\.\d{3})?$", re.IGNORECASE)


def attack_threat_model(tags: List[SigmaRuleTag]) -> List[Dict]:
    """
    Build the "threat" list of an Elastic Security rule from the ATT&CK tags of a Sigma rule.

    Every tactic tag becomes one entry with the tagged techniques that belong to this tactic
    according to the ATT&CK data. Subtechniques are listed under their technique. Tactics without
    a matching technique are left out. The ATT&CK data is only loaded if the rule has at least one
    technique and one other ATT&CK tag.
    """
    attack_tags = [tag for tag in tags if tag.namespace == "attack"]
    techniques = list(
        dict.fromkeys(
            tag.name.upper()
            for tag in attack_tags
            if technique_tag_pattern.match(tag.name)
        )
    )
    tactic_candidates = list(
        dict.fromkeys(
            tag.name.lower().replace("_", "-")
            for tag in attack_tags
            if not technique_tag_pattern.match(tag.name)
        )
    )
    if not techniques or not tactic_candidates:
        return []

    from sigma.data.mitre_attack import (
        mitre_attack_tactics,
        mitre_attack_techniques,
        mitre_attack_techniques_tactics_mapping,
    )

    tactic_ids = {name: tactic_id for tactic_id, name in mitre_attack_tactics.items()}
    threats = []
    for tactic in tactic_candidates:
        tactic_id = tactic_ids.get(tactic)
        if (
            tactic_id is None
        ):  # group, software or other non-tactic tag, or unknown tactic
            continue

        technique_entries: Dict[str, Dict] = {}
        for technique in techniques:
            technique_id = technique.split(".")[0]
            if technique not in mitre_attack_techniques:
                continue  # unknown or outdated ID
            if tactic not in mitre_attack_techniques_tactics_mapping.get(technique, []):
                continue
            entry = technique_entries.setdefault(
                technique_id,
                {
                    "id": technique_id,
                    "reference": f"https://attack.mitre.org/techniques/{technique_id}",
                    "name": mitre_attack_techniques.get(technique_id, technique_id),
                    "subtechnique": [],
                },
            )
            if technique != technique_id:
                entry["subtechnique"].append(
                    {
                        "id": technique,
                        "reference": f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}",
                        "name": mitre_attack_techniques[technique],
                    }
                )

        if technique_entries:
            threats.append(
                {
                    "tactic": {
                        "id": tactic_id,
                        "reference": f"https://attack.mitre.org/tactics/{tactic_id}",
                        "name": tactic.replace("-", " ").title(),
                    },
                    "framework": "MITRE ATT&CK",
                    "technique": list(technique_entries.values()),
                }
            )
    return threats
