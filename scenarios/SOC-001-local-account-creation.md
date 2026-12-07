# SOC-001: Local Account Creation (Windows)

| | |
|---|---|
| **Platform** | Windows (WIN-VM) |
| **MITRE ATT&CK** | T1136.001 — Create Account: Local Account |
| **Tools involved** | Splunk Enterprise, Wazuh |
| **Related incident** | [INC-001](../incidents/INC-001-local-account-creation.md) |

## 1. Objective

Validate that both platforms generate a usable alert when a local Windows
account is created, and compare how much detection engineering effort each
platform required to get there (hand-written vs. built-in).

## 2. Attack Simulation

A local Windows account (`soctest002`) was created on WIN-VM
(`DESKTOP-L3EG03R`) with `net user soctest002 <password> /add`, performed
by the lab operator (`[redacted - lab operator]`) as a controlled test action — not
a simulated attacker action in the usual sense, since account creation via
`net user` is normal admin activity rather than an exploit. The value of
this scenario is in comparing how each platform instruments routine,
sensitive identity events.

## 3. MITRE ATT&CK Mapping

| Technique | Tactic | Source | Tagging |
|---|---|---|---|
| T1136.001 — Create Account: Local Account | Persistence | Wazuh rule 60109 | **Tool-tagged** — `rule.mitre.id` is native to the Wazuh alert |

The Splunk side of this scenario has no native MITRE tagging on the alert
itself; T1136.001 in this document's header is an analyst-assigned label
applied while writing this scenario, cross-checked against MITRE's
technique definition.

## 4. Required Telemetry

Windows Security event log, EventCode `4720` ("A user account was
created"), collected via:
- **Splunk**: Windows Universal Forwarder monitoring `WinEventLog:Security`
- **Wazuh**: Wazuh agent on WIN-VM, default Windows Security event
  collection (no custom `ossec.conf` change required for this scenario)

## 5. Splunk Detection Logic

```
index=* host="DESKTOP-L3EG03R" EventCode=4720
```

Scheduled as a saved search ("Local account created (4720)"), cron
`*/5 * * * *`, searching the last 15 minutes, throttled on
`Account_Name` so one new account produces one notification rather than
one per matching log line. See `detections/splunk/account-created-4720.spl`.

**Status: Validated.** Fired correctly against the test account creation.

## 6. Wazuh Detection Logic

Wazuh's built-in rule `60109` (shipped in Wazuh's default Windows ruleset,
not custom-written for this lab) matches the equivalent decoded Security
event collected by the agent.

```
agent.name: WIN-VM AND rule.id: 60109
```

**Status: Validated.** 2 hits observed, `subjectUserName: [redacted]`, `targetUserName: soctest002`.

## 7. Detection Results

| Platform | Result |
|---|---|
| Splunk | **Validated** — scheduled alert fired on EventCode 4720 |
| Wazuh | **Validated** — built-in rule 60109 fired, native MITRE tag present |

## 8. Evidence

- `evidence/INC-001-local-account-creation/splunk_eventcode-4720.png` — 1 event,
  `EventCode=4720`, `ComputerName=DESKTOP-L3EG03R`.
- `evidence/INC-001-local-account-creation/wazuh_rule-60109.png` — 2 hits,
  `targetUserName: soctest002`.

## 9. Investigation Procedure

1. Confirm `subjectUserName` (who performed the creation) against
   `targetUserName` (the account created) in the Wazuh alert detail.
2. Check for follow-on activity by the new account: logon events
   (EventCode 4624) and privilege-escalation indicators (EventCode
   4672/4728/4732) in the retention window.
3. Confirm the creation was authorized/expected (change ticket, known lab
   activity, etc.) before closing as benign.

Full walkthrough of this investigation: [INC-001](../incidents/INC-001-local-account-creation.md).

## 10. False-Positive Considerations

Account creation is routine IT/admin activity, so this alert is high
volume relative to its severity in a real environment — both saved
searches/rules here are intentionally unthrottled on severity and rely on
the investigation step (confirming who created the account and whether
follow-on activity occurred) to separate benign admin activity from
account-creation used for persistence. Neither platform's rule in this lab
attempts to pre-filter "known good" account-creation sources (e.g. a
specific admin workstation or service account) — that tuning is a
documented next step, not implemented here.

## 11. Recommended Response

- Verify the creating account and target account against change-management
  records or known lab activity.
- If unauthorized: disable the new account immediately, and review the
  creating account's recent activity and authentication source.
- If authorized: close with a note of who approved it (as done here for
  the lab's own test account).

## 12. Limitations

- Wazuh's MITRE tagging advantage here reflects its built-in ruleset, not
  superior detection engineering by this project — the comparison is
  honest about that (see the tool-comparison note below).
- No privilege escalation or logon activity was observed for
  `soctest002` after creation in this lab — confirmed, not assumed, per
  [INC-001](../incidents/INC-001-local-account-creation.md).

## Tool comparison

| | Splunk | Wazuh |
|---|---|---|
| Detection logic | Custom SPL, hand-written for this lab | Built-in rule, no custom work needed |
| Setup effort | Medium (forwarder config + alert + throttle) | None (ships out of the box) |
| MITRE tagging | Manual (analyst-assigned) | Native (`rule.mitre.id` on the alert) |

This is one of the clearest side-by-side differences in the lab: Wazuh
ships with Windows account-management detections pre-built and
MITRE-tagged; Splunk required writing and tagging the logic by hand. The
trade-off is that Splunk's SPL is fully visible and editable by the
analyst, while Wazuh's built-in rule content lives in vendor-maintained
XML that is less immediately legible without looking it up.
