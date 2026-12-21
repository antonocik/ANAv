TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.007": ("JavaScript/JScript", "Execution"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1005": ("Data from Local System", "Collection"),
    "T1505.003": ("Web Shell", "Persistence"),
    "T1068": ("Exploitation for Privilege Escalation", "Privilege Escalation"),
    "T1548": ("Abuse Elevation Control Mechanism", "Privilege Escalation"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.004": ("Credential Stuffing", "Credential Access"),
    "T1498": ("Network Denial of Service", "Impact"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1571": ("Non-Standard Port", "Command and Control"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1567": ("Exfiltration Over Web Service", "Exfiltration"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1490": ("Inhibit System Recovery", "Impact"),
    "T1552.001": ("Credentials In Files", "Credential Access"),
}

TACTIC_ORDER = [
    "Reconnaissance", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Credential Access", "Discovery", "Collection",
    "Command and Control", "Exfiltration", "Impact",
]


def describe(codes: list[str]) -> list[dict[str, str]]:
    result = []
    for code in codes:
        name, tactic = TECHNIQUES.get(code, ("Unknown Technique", "Unknown"))
        result.append({"id": code, "name": name, "tactic": tactic})
    return result


def coverage(hit_codes: set[str]) -> list[dict]:
    return [
        {
            "tactic": tactic,
            "techniques": [code for code in hit_codes
                           if TECHNIQUES.get(code, ("", ""))[1] == tactic],
        }
        for tactic in TACTIC_ORDER
    ]
