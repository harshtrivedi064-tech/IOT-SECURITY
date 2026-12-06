"""MITRE ATT&CK technique & tactic mapper for IoT honeypot telemetry."""

from __future__ import annotations

import re
from typing import Any

_BASE_MAPPING: dict[str, dict[str, str]] = {
    "brute_force": {
        "tactic": "Credential Access",
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "subtechnique_id": "T1110.001",
        "description": "Adversary attempts repeated authentication using default or dictionary IoT credentials.",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "port_scan": {
        "tactic": "Reconnaissance",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "subtechnique_id": "",
        "description": "Adversary enumerates exposed IoT ports and management services across the host.",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "malware_drop": {
        "tactic": "Command and Control",
        "technique_id": "T1105",
        "technique_name": "Ingress Tool Transfer",
        "subtechnique_id": "",
        "description": "Adversary transfers external malware binaries (e.g., Mirai/Mozi ELF payloads) onto the IoT target.",
        "url": "https://attack.mitre.org/techniques/T1105/",
    },
    "command_injection": {
        "tactic": "Execution",
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "subtechnique_id": "T1059.004",
        "description": "Adversary executes arbitrary Unix/BusyBox shell commands on the embedded device.",
        "url": "https://attack.mitre.org/techniques/T1059/004/",
    },
    "suspicious_activity": {
        "tactic": "Discovery",
        "technique_id": "T1082",
        "technique_name": "System Information Discovery",
        "subtechnique_id": "",
        "description": "Unclassified anomalous probing or device fingerprinting against an IoT sensor.",
        "url": "https://attack.mitre.org/techniques/T1082/",
    },
}


def map_mitre(attack_type: str, event: Any | None = None) -> dict[str, str]:
    base = dict(_BASE_MAPPING.get(attack_type, _BASE_MAPPING["suspicious_activity"]))

    if event is not None:
        protocol = (
            event.get("protocol", "") if isinstance(event, dict) else getattr(event, "protocol", "")
        ).lower()
        shell_cmd = (
            event.get("shell_command", "") if isinstance(event, dict) else getattr(event, "shell_command", "")
        ).lower()

        if protocol == "http" and attack_type == "command_injection":
            base["tactic"] = "Initial Access"
            base["technique_id"] = "T1190"
            base["technique_name"] = "Exploit Public-Facing Application"
            base["subtechnique_id"] = "T1059.004"
            base["url"] = "https://attack.mitre.org/techniques/T1190/"
        elif re.search(r"\b(cat\s+/proc|uname|arch|lscpu)\b", shell_cmd):
            base["subtechnique_id"] = "T1082"

    return base
