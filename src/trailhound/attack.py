"""The slice of MITRE ATT&CK (Enterprise, Cloud/IaaS) that TrailHound's rules refer to."""

from __future__ import annotations

TECHNIQUES: dict[str, tuple[str, list[str]]] = {
    "T1078.004": (
        "Valid Accounts: Cloud Accounts",
        ["initial-access", "persistence", "privilege-escalation", "defense-evasion"],
    ),
    "T1087.004": ("Account Discovery: Cloud Account", ["discovery"]),
    "T1069.003": ("Permission Groups Discovery: Cloud Groups", ["discovery"]),
    "T1580": ("Cloud Infrastructure Discovery", ["discovery"]),
    "T1526": ("Cloud Service Discovery", ["discovery"]),
    "T1619": ("Cloud Storage Object Discovery", ["discovery"]),
    "T1098": ("Account Manipulation", ["persistence", "privilege-escalation"]),
    "T1098.001": ("Account Manipulation: Additional Cloud Credentials", ["persistence", "privilege-escalation"]),
    "T1098.003": ("Account Manipulation: Additional Cloud Roles", ["persistence", "privilege-escalation"]),
    "T1136.003": ("Create Account: Cloud Account", ["persistence"]),
    "T1648": ("Serverless Execution", ["execution"]),
    "T1651": ("Cloud Administration Command", ["execution"]),
    "T1530": ("Data from Cloud Storage", ["collection"]),
    "T1537": ("Transfer Data to Cloud Account", ["exfiltration"]),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", ["defense-evasion"]),
    "T1562.007": ("Impair Defenses: Disable or Modify Cloud Firewall", ["defense-evasion"]),
    "T1562.008": ("Impair Defenses: Disable or Modify Cloud Logs", ["defense-evasion"]),
    "T1535": ("Unused/Unsupported Cloud Regions", ["defense-evasion"]),
    "T1552.005": ("Unsecured Credentials: Cloud Instance Metadata API", ["credential-access"]),
    "T1555.006": ("Credentials from Password Stores: Cloud Secrets Management Stores", ["credential-access"]),
    "T1556.006": (
        "Modify Authentication Process: Multi-Factor Authentication",
        ["credential-access", "defense-evasion", "persistence"],
    ),
    "T1110.001": ("Brute Force: Password Guessing", ["credential-access"]),
    "T1496.001": ("Resource Hijacking: Compute Hijacking", ["impact"]),
    "T1485": ("Data Destruction", ["impact"]),
}

TACTIC_ORDER = [
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "exfiltration",
    "impact",
]


def name(technique: str) -> str:
    return TECHNIQUES.get(technique, (technique, []))[0]


def tactics(technique: str) -> list[str]:
    return TECHNIQUES.get(technique, ("", []))[1]


def url(technique: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"
