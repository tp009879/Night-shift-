"""The MITRE ATT&CK techniques NightShift can point to.

ATT&CK is a public catalogue of attacker behaviour. Each name and tactic below was
checked against https://attack.mitre.org on 23 December 2026 (ATT&CK v20.1).
Note that the tactic once called "Defense Evasion" is named "Stealth" for T1078.
"""

CHECKED = "ATT&CK v20.1, 23 December 2026"

TECHNIQUES = {
    "T1078": ("Valid Accounts", "Stealth, Persistence, Privilege Escalation, Initial Access"),
    "T1098.007": ("Account Manipulation: Additional Local or Domain Groups", "Persistence, Privilege Escalation"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1136.001": ("Create Account: Local Account", "Persistence"),
    "T1136.002": ("Create Account: Domain Account", "Persistence"),
}


def describe(technique_id):
    name, tactics = TECHNIQUES[technique_id]
    url = f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/"
    return {"id": technique_id, "name": name, "tactics": tactics, "url": url}
