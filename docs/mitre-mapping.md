# MITRE ATT&CK Mapping

Each row notes whether the technique ID is **tool-tagged** (reported
natively by Splunk/Wazuh on the alert itself) or **analyst-assigned** (a
judgment call made while writing this project's documentation, cross-
checked against MITRE's technique definitions but not emitted by the tool).
Keeping this distinction explicit matters: a tool-tagged ID reflects the
vendor's detection content, while an analyst-assigned ID reflects this
project's own interpretation and could reasonably be mapped differently by
another analyst.

| Scenario | Technique | Tactic | Source | Tagging |
|---|---|---|---|---|
| SOC-001 | T1136.001 - Create Account: Local Account | Persistence | Wazuh rule 60109 | Tool-tagged (`rule.mitre.id`) |
| SOC-003 | T1110 - Brute Force | Credential Access | Wazuh rule 5710 + custom rule 100200 | Mixed: 5710's tactic grouping is tool-native; T1110 on rule 100200 is analyst-assigned, matching Wazuh's own convention for this technique |
| SOC-004 | T1059.001 - PowerShell; T1027 - Obfuscated Files or Information | Execution; Defense Evasion | Custom rule 100300 | Analyst-assigned |
| SOC-004 (supporting) | T1059.004 - Unix Shell (general process execution via auditd) | Execution | auditd `soc_exec` watch | Analyst-assigned; no Wazuh rule emits this ID for the auditd evidence in this lab |
| SOC-005 | T1110.001 - Brute Force: Password Guessing | Credential Access | Shared with SOC-003 | Analyst-assigned (narrower sub-technique than the parent T1110 used for SOC-003's detection rules) |
| Linux sudo/privileged use (supporting, see SOC-002 evidence) | T1078 - Valid Accounts; T1548.003 - Sudo and Sudo Caching | Defense Evasion, Persistence, Privilege Escalation, Initial Access | Wazuh rules 5501/5402 | Tool-tagged |

## SOC-002 is deliberately not MITRE-mapped

SOC-002 (File Integrity Monitoring) also does not appear in the table
above. An earlier version of this scenario and of custom rule 100100
carried `T1565.001 - Data Manipulation: Stored Data Manipulation` (Impact
tactic) — on review, that mapping was removed. FIM is a defensive
monitoring capability: it reports that a file changed, not that the
change was malicious. The activity that triggers this scenario's
detections is the lab operator's own controlled create/modify/delete test
traffic used to validate FIM, not observed adversary data manipulation.
Tagging routine validation-test activity with an Impact-tactic technique
would misrepresent it as observed attacker behavior. See
`scenarios/SOC-002-file-integrity-monitoring.md`, section 3, for the full
reasoning.

## INC-002 is deliberately not MITRE-mapped

INC-002 (the Wazuh Vulnerability Detection finding burst) does not appear
in the table above. ATT&CK technique IDs describe adversary behavior that
was *observed*; a passive CVE-feed match against an installed package
inventory is a precondition an attacker could exploit, not a technique
anyone executed. An earlier draft of this document mapped INC-002 to
T1588.006 ("Obtain Capabilities: Vulnerabilities") under an "adversary-
perspective" framing — on review, that mapping was removed: T1588.006
specifically describes an *adversary* acquiring vulnerability information
for their own operations, which does not describe a defensive scan result.
Forcing a MITRE mapping onto every finding, including ones that aren't
adversary techniques, is exactly the kind of overstatement this document
exists to avoid. See `incidents/INC-002-vulnerability-scan-burst.md` for
the full reasoning.

## Why this distinction is called out explicitly

A common weakness in junior-analyst detection write-ups is presenting
every MITRE ID as if the SIEM "detected the technique," when in many cases
a human mapped a generic alert to an ATT&CK ID after the fact. This
project draws that line deliberately: where `rule.mitre.id` appears
natively on a Wazuh alert, the ID came from the tool; everywhere else, it
reflects this project's own analysis and is labeled as such.
