# INC-001: Local Account Creation on WIN-VM

## Incident ID
INC-001

## Alert Source
Wazuh (built-in rule 60109) and Splunk (scheduled saved search "Local
account created (4720)")

## Detection Rule
- Wazuh rule `60109` (default Windows ruleset)
- Splunk saved search on `EventCode=4720`, see
  `detections/splunk/account-created-4720.spl`

## Severity and Priority
**Severity:** Low. **Priority:** P4 (routine triage, no urgency) — account
creation is sensitive but this instance was immediately traceable to known
lab activity with no follow-on indicators.

## Incident Summary
A local user account (`soctest002`) was created on WIN-VM
(`DESKTOP-L3EG03R`). Both Wazuh (built-in rule 60109) and Splunk (scheduled
alert on EventCode 4720) generated an alert for the account-creation event
within their respective polling windows.

## Initial Triage
- Alert reviewed within the same session it fired (lab conditions — no
  real on-call SLA applies here, but the triage steps below mirror a real
  initial-triage pass).
- `targetUserName` (`soctest002`) confirmed as a new, not pre-existing,
  account.
- `subjectUserName` (`[redacted - lab operator]`, the creating account) confirmed
  as the lab operator's own admin account, not an unrecognized identity.

## Evidence Collected
- `evidence/INC-001-local-account-creation/splunk_eventcode-4720.png` — Splunk
  alert detail, 1 event, `EventCode=4720`, `ComputerName=DESKTOP-L3EG03R`.
- `evidence/INC-001-local-account-creation/wazuh_rule-60109.png` — Wazuh alert
  detail, 2 hits, `subjectUserName: [redacted]`,
  `targetUserName: soctest002`.

## Investigation Timeline
| Time | Event |
|---|---|
| T+0 | `soctest002` created via `net user ... /add` |
| T+0 (near-real-time) | Wazuh rule 60109 fires on the corresponding agent telemetry |
| T+0 to T+5m | Splunk scheduled alert (5-min cron) catches EventCode 4720 on its next run |
| T+5m (approx.) | Alert reviewed: creator and target account confirmed |
| T+5m (approx.) | Checked for follow-on logon/privilege-escalation activity — none found |

## Findings
- The account was created by the lab operator's own recognized
  administrative account, not an unknown or unauthorized identity.
- No subsequent logon events (EventCode 4624) were observed for
  `soctest002` in the retention window checked.
- No privilege-escalation indicators (EventCode 4672, 4728, 4732) were
  observed for `soctest002`.

## Scope and Impact
Single host (WIN-VM), single account. No evidence of lateral movement,
privilege escalation, or use of the new account beyond its creation. No
other hosts or accounts affected.

## False-Positive Assessment
Not a false positive — the account genuinely was created, and both
platforms correctly alerted on a real event. It is assessed as **benign,
authorized activity** rather than a true security incident, which is a
distinct judgment from "the alert didn't fire correctly."

## Containment Recommendation
None required. No containment action (disabling the account, isolating the
host) was warranted given the confirmed-benign creator and absence of
follow-on activity. Had the creator been unrecognized, immediate
containment recommendation would have been: disable `soctest002`, and
review the creating account's recent authentication source and activity.

## Remediation Recommendation
No remediation required for this instance. General recommendation
(not specific to this incident): maintain a change-management record for
lab/test account creation so future triage can confirm authorization
faster, without re-deriving it from scratch each time.

## Escalation Decision
**Not escalated.** Closed at initial-triage level — findings were
conclusive (known creator, no follow-on activity) and did not meet this
project's own bar for escalation to deeper investigation.

## Final Disposition
**Closed — benign, confirmed test activity.** No privilege escalation or
anomalous logon activity followed account creation.

## Related Scenario
[SOC-001](../scenarios/SOC-001-local-account-creation.md)
