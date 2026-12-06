# SOC-004: Encoded PowerShell from cmd.exe (Windows)

| | |
|---|---|
| **Platform** | Windows (WIN-VM) |
| **MITRE ATT&CK** | T1059.001 — Command and Scripting Interpreter: PowerShell, T1027 — Obfuscated Files or Information |
| **Tools involved** | Splunk Enterprise, Wazuh, Sysmon |

## 1. Objective

Detect a behavioral (IOA) pattern — `cmd.exe` spawning `powershell.exe`
with a base64-encoded command — rather than a static indicator like a
known-bad hash or filename, and validate the same underlying telemetry
independently on both platforms given their different retention models.

## 2. Attack Simulation

```
cmd.exe /c powershell.exe -enc <base64-encoded-command>
```

This is a common LOLBin technique real attackers use to obscure what a
PowerShell command actually does from casual log review. Telemetry source:
Sysmon EventCode 1 (process creation), forwarded to both Splunk
(`WinEventLog:Microsoft-Windows-Sysmon/Operational`) and Wazuh (agent-side
Sysmon log collection, `sysmon_event1` rule group).

## 3. MITRE ATT&CK Mapping

| Technique | Tactic | Source | Tagging |
|---|---|---|---|
| T1059.001 — PowerShell | Execution | Custom rule 100300 | **Analyst-assigned** |
| T1027 — Obfuscated Files or Information | Defense Evasion | Custom rule 100300 | **Analyst-assigned** |
| T1059.004 — Unix Shell (supporting, auditd evidence) | Execution | `auditd` `soc_exec` watch | **Analyst-assigned**; no Wazuh rule emits this ID for the auditd evidence in this lab |

## 4. Required Telemetry

Sysmon EventCode 1 (process creation) with `ParentImage` and `CommandLine`
fields populated — both platforms need this specific field-level detail,
not just "a process ran."

## 5. Splunk Detection Logic

Wazuh only stores and indexes telemetry that matches a rule (it does not
archive all raw Sysmon events by default), so this was independently
cross-checked against the full raw Sysmon stream in Splunk, which forwards
everything regardless of rule matches:

```spl
index=* host="DESKTOP-L3EG03R" sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 CommandLine="*-enc*" ParentImage="*cmd.exe"
```

What each part does: `sourcetype=...Sysmon/Operational` scopes to process-
creation telemetry only; `EventCode=1` is Sysmon's process-creation event;
`CommandLine="*-enc*"` and `ParentImage="*cmd.exe"` together require both
conditions of the behavioral pattern, not just one (an encoded
command alone, or any child of cmd.exe alone, would be far too noisy).
Run ad hoc / via dashboard rather than as a scheduled alert in this lab.
See `detections/splunk/encoded-powershell.spl`.

**Status: Validated.**
- `splunk_sysmon-event1_all-powershell_264-events.png` — baseline, all
  `powershell.exe` process-creation events (264 over 24h), including
  benign ones, shown to demonstrate the noise floor this detection narrows
  down from.
- `splunk_sysmon-event1_encoded-cmd_parent-cmdexe_5-events.png` — narrowed
  to the specific IOA pattern (5 events matching both conditions).

## 6. Wazuh Detection Logic

Custom rule 100300 (`detections/wazuh/local_rules.xml`) matches on
`win.eventdata.parentImage` ending in `cmd.exe` AND
`win.eventdata.commandLine` containing `-enc`/`-encodedcommand`, using
anchored `pcre2` field matching (not substring search — see the
false-positive note below).

```
agent.name: WIN-VM AND rule.id: 100300
```

**Status: Validated.** 1 hit, Dec 3 2026 — see
`evidence/SOC-004-encoded-powershell/wazuh_discover_rule-100300_hit.png`.

## 7. Detection Results

| Platform | Result |
|---|---|
| Splunk | **Validated** — 5 matching events confirmed against raw Sysmon telemetry |
| Wazuh | **Validated** — custom rule 100300 fired once on the test run |
| Wazuh, Linux auditd analog | **Validated (supporting evidence only)** — confirms process-execution auditing works on Linux, but no equivalent custom Wazuh rule exists for it in this lab |

## 8. Evidence

- `evidence/SOC-004-encoded-powershell/wazuh_discover_rule-100300_hit.png`
- `evidence/SOC-004-encoded-powershell/wazuh_custom-rule-100300_xml.png`
- `evidence/SOC-004-encoded-powershell/splunk_sysmon-event1_all-powershell_264-events.png`
- `evidence/SOC-004-encoded-powershell/splunk_sysmon-event1_encoded-cmd_parent-cmdexe_5-events.png`
- `evidence/SOC-004-encoded-powershell/wazuh_auditd_soc-exec_hits.png`
- `evidence/SOC-004-encoded-powershell/wazuh_auditd_soc-exec_hits_v2.png`

### Supporting evidence: Linux-side process auditing (auditd)

As a Linux analog to Sysmon process-creation visibility, `auditd` was
installed and configured on UBUNTU-AGENT with an execve watch:

```bash
auditctl -a always,exit -F arch=b64 -S execve -k soc_exec
```

Verified live with `ausearch -k soc_exec -ts recent` showing 4 matching
executions — confirming process-execution auditing works end-to-end on
the Linux side as well, even though no equivalent custom Wazuh rule was
built for it in this lab (documented as an open extension, not a gap in
what was tested).

**Note:** `auditd` was initially and incorrectly reported as "already
installed" earlier in this project before being double-checked
(`which auditctl` was in fact empty) — see `docs/troubleshooting.md` for
this as a concrete example of the project's "never mark done without
evidence" rule catching a real discrepancy.

## 9. Investigation Procedure

1. Pull the full `CommandLine` for the matching event and decode the
   base64 payload offline (never execute it) to determine actual intent.
2. Identify the parent process chain beyond `cmd.exe` — what launched
   `cmd.exe` itself — to establish whether this looks like an interactive
   admin session or a scripted/automated chain (more suspicious).
3. Check the user context (`User` field) the process ran under, and
   whether that account's other activity around the same time is
   consistent with legitimate administration.
4. Cross-reference the decoded command against known-benign admin
   tooling (some legitimate deployment/management tools do use encoded
   PowerShell) before escalating as malicious.

## 10. False-Positive Considerations

- Early versions of this search/rule used **loose substring matching** on
  process names and incorrectly matched unrelated processes
  (`splunk-powershell.exe`, `smartscreen.exe`, `backgroundTaskHost.exe`).
  **Fixed** by switching to exact/anchored field matching (`pcre2`-anchored
  patterns in the Wazuh rule, anchored field search in Splunk).
- Legitimate IT automation and some deployment tools do use
  `-EncodedCommand` for legitimate reasons (passing complex arguments
  safely) — this pattern alone is suspicious-but-not-conclusive and should
  be paired with context (step 4 above) rather than treated as automatic
  confirmation of compromise.

## 11. Recommended Response

- Decode and review the command content before any containment decision.
- If malicious: isolate the host, capture a memory/process snapshot if
  possible, and investigate the parent process chain back to initial
  access.
- If benign (known admin tooling): document the finding as an allowed
  exception rather than silently suppressing the rule, so future hits from
  a genuinely different source are still caught.

## 12. Limitations

- This scenario validates detection of the *pattern*, not detection
  *at scale* — only one test execution was run per platform, so this does
  not establish the rule's false-positive rate under real, busy endpoint
  conditions.
- No equivalent custom Wazuh rule exists for the Linux `auditd` evidence;
  it is retained as supporting evidence of Linux process-auditing
  capability, not a completed Linux-side detection for this specific
  pattern.

## Tool comparison

| | Splunk | Wazuh |
|---|---|---|
| Raw telemetry retention | All Sysmon events forwarded and indexed | Only rule-matched events are stored by default |
| Detection logic | Hand-written SPL, run ad hoc / via dashboard | Hand-written correlation rule, runs continuously and tags MITRE natively |
| False-positive handling | Required switching from substring match to exact field match | Field-exact `pcre2` matching from the start |
