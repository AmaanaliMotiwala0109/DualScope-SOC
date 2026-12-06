# Splunk Detection Logic — Query-by-Query Walkthrough

This document explains every SPL query in `detections/splunk/` in plain
terms — written for interview use, so each query can be explained line by
line without assuming the reader already knows Splunk's search language.
It doesn't change any working query; it explains the ones already in the
repo (see `detections/splunk/*.spl` for the exact, runnable SPL).

---

## 1. `account-created-4720.spl` — Local account created

```spl
index=* host="DESKTOP-L3EG03R" EventCode=4720
```

**What it detects:** a new local Windows account being created on
WIN-VM, via Windows Security event ID 4720.

**Why each part is there:**
- `index=*` — search across all indexes (the lab uses a small number of
  indexes, so this is intentionally broad rather than scoped to a named
  index).
- `host="DESKTOP-L3EG03R"` — restrict to the one Windows endpoint this
  scenario cares about, so the same EventCode on a different host doesn't
  get mixed in.
- `EventCode=4720` — the exact Windows Security event ID for "a user
  account was created." This is the single most important filter: without
  it, the search would return every Security event on the host.

**Scheduling:** saved as "Local account created (4720)", cron
`*/5 * * * *` (every 5 minutes), searching the last 15 minutes, alert
type "Number of Results > 0", throttled on `Account_Name` so one new
account triggers one notification, not one per raw log line matched in
overlapping scheduled runs.

**Expected output:** one result row per account-creation event, with
fields including `Account_Name` (the new account) and
`Caller_User_Name`/`Subject_Account_Name` (who created it).

**Investigation steps:** see
[SOC-001, section 9](../scenarios/SOC-001-local-account-creation.md#9-investigation-procedure).

**Known limitations:** no filter distinguishes expected/authorized account
creation (e.g. from a known provisioning workflow) from unexpected
creation — every match raises the same alert, relying on human triage.

---

## 2. `brute-force-ubuntu.spl` — SSH brute force (aggregated)

```spl
index=* host="ubuntuwazuhagents" source="/var/log/auth.log" ("Failed password" OR "Invalid user")
| rex field=_raw "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| bin _time span=2m
| stats count by _time, src_ip
| where count>=5
```

**What it detects:** 5 or more failed SSH login attempts from the same
source IP within the same 2-minute bucket — a classic brute-force
signature.

**Why each command is used:**
- `index=* host="ubuntuwazuhagents" source="/var/log/auth.log" (...)` —
  the base filter: only lines from the Linux agent's authentication log
  that contain either of the two failed-login message shapes OpenSSH
  produces (`Failed password` for a wrong password against a valid
  username, `Invalid user` for an attempt against a username that doesn't
  exist). Both matter for brute force, since attackers often guess
  usernames too.
- `rex field=_raw "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"` — `auth.log`
  lines are unstructured text, not pre-parsed fields, so `rex` (regular
  expression extraction) pulls the attacking IP address out of the raw
  text into a new field called `src_ip`, so the next commands can group by
  it.
- `bin _time span=2m` — groups events into fixed 2-minute time buckets.
  Without this, `stats` would need an exact-match timestamp, which almost
  never happens for naturally-spaced login attempts.
- `stats count by _time, src_ip` — counts how many failed/invalid-user
  events happened per source IP per 2-minute bucket.
- `where count>=5` — the actual detection threshold: only keep buckets
  with 5 or more attempts from one IP, which is the line between "a user
  mistyped their password a couple of times" and "something is
  systematically guessing passwords."

**Scheduling:** cron `*/5 * * * *`, searching the last 15 minutes,
throttled on `src_ip`.

**Expected output:** one row per (time bucket, source IP) combination that
crossed the threshold, with the `count` field showing how many attempts
were seen.

**Investigation steps:** see
[SOC-003, section 9](../scenarios/SOC-003-ssh-bruteforce.md#9-investigation-procedure).

**Known limitations:**
- Re-fires every 5 minutes while the pattern is still present in the
  trailing 15-minute window — this is expected/correct behavior for a
  stateless scheduled search (each run independently re-evaluates "is
  there still a pattern right now"), not a bug, but it is a real
  difference from Wazuh's stateful correlation rule, which required a
  suppression fix (see `docs/troubleshooting.md`, item 15).
- A distributed brute force (many source IPs, each under 5 attempts)
  would not cross the `count>=5` threshold for any single IP and would
  not be caught by this query.
- The 2-minute bin size and 5-attempt threshold are lab defaults, not
  values tuned against a real baseline of legitimate user mistype rates.

---

## 3. `dashboard-panels.spl` — "SOC Lab Overview" dashboard

Four independent panels, each with its own query.

### Panel 1 — Log sources

```spl
index=* | stats count by host, sourcetype, index
```

**What it detects:** nothing by itself — this is a health/inventory panel
showing which hosts are sending which kind of data, used to confirm all
forwarders are actually delivering telemetry (the first thing to check
before trusting any other panel's "zero results").

### Panel 2 — Top Windows Security events

```spl
index=* host="DESKTOP-L3EG03R" source="WinEventLog:Security" EventCode IN (4624,4625,4720,4726)
| eval action=case(EventCode=4624,"logon success",EventCode=4625,"logon Failed",EventCode=4720,"Account Created",EventCode=4726,"Account Deleted")
| stats count by action
```

**Why each part:** the base search narrows to four specific, security-
relevant Windows event codes (logon success/failure, account
created/deleted) rather than all Security events, which are extremely
high-volume; `eval ... case(...)` translates the numeric `EventCode` into
a human-readable label; `stats count by action` produces the bar/column
chart counts.

### Panel 3 — Top Sysmon processes

```spl
index=* host="DESKTOP-L3EG03R" source="*Sysmon*" EventCode=1
NOT Image="C:\\Program Files\\SplunkUniversalForwarder\\*"
| stats count by Image
| sort - count
| head 10
```

**Why each part:** `EventCode=1` scopes to Sysmon process-creation events;
`NOT Image="...SplunkUniversalForwarder\\*"` excludes the forwarder's own
helper-process noise (without this, the forwarder itself dominates the top
10 and hides genuinely interesting processes); `sort - count | head 10`
keeps only the busiest 10 processes for a readable chart.

### Panel 4 — Linux sudo commands

```spl
index=* host="ubuntuwazuhagents" source="/var/log/auth.log" sudo COMMAND
| rex "COMMAND=(?<cmd>.+)$"
| search NOT cmd="*seed-passwd*"
| table _time cmd
```

**Why each part:** filters to `sudo` command-execution log lines;
`rex "COMMAND=(?<cmd>.+)$"` extracts the actual command text after
`COMMAND=`; `NOT cmd="*seed-passwd*"` is a deliberate safety filter added
after a real incident — the Splunk forwarder's admin seed password was
once passed on a `sudo` command line and ended up indexed via this exact
panel's search before the filter existed (see `docs/troubleshooting.md`,
item 14, and `LIMITATIONS.md`). Kept here as documented, honest history
rather than a silently scrubbed query.

**Investigation steps (all dashboard panels):** this dashboard is a
situational-awareness view, not an alerting mechanism — panels 2-4 are
starting points for drilling into the underlying raw events (via `index=*
host=... EventCode=...` style searches) once something in the chart looks
anomalous, not alerts in themselves.

**Known limitations:** none of the four panels are scheduled alerts; they
require a human to look at the dashboard. Turning panel 2 or 3 into a
scheduled alert (e.g. "more than N account-deletion events in an hour") is
a documented possible extension, not implemented here.

---

## 4. `encoded-powershell.spl` — Encoded PowerShell from cmd.exe

```spl
index=* host="DESKTOP-L3EG03R" sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 CommandLine="*-enc*" ParentImage="*cmd.exe"
```

**What it detects:** the specific LOLBin behavior pattern of `cmd.exe`
launching `powershell.exe` with an encoded command argument.

**Why each part:**
- `sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational"
  EventCode=1` — scope to Sysmon process-creation telemetry specifically
  (not the Windows-native Security log, which doesn't capture full command
  lines the same way).
- `CommandLine="*-enc*"` — the command line contains the PowerShell
  encoded-command flag (covers both `-enc` and `-EncodedCommand`, since
  Splunk's wildcard match here is case-insensitive by default and matches
  either form as a substring).
- `ParentImage="*cmd.exe"` — requires the parent process to be `cmd.exe`
  specifically, narrowing from "any encoded PowerShell invocation" (which
  includes many legitimate automation tools) to the specific LOLBin chain
  this scenario targets.

**Expected output:** one row per matching process-creation event, with
`CommandLine`, `ParentImage`, `User`, and timestamp fields available for
investigation.

**Investigation steps:** see
[SOC-004, section 9](../scenarios/SOC-004-encoded-powershell.md#9-investigation-procedure).

**Known limitations:**
- Run ad hoc / via dashboard in this lab, not as a scheduled alert.
- An earlier version of this search used unanchored substring matching on
  process names generally and matched unrelated processes
  (`splunk-powershell.exe`, `smartscreen.exe`) before being narrowed to the
  specific `CommandLine`/`ParentImage` field combination shown here — see
  `docs/troubleshooting.md`, item 8.
- Only tested against one controlled execution in this lab; the query's
  real-world false-positive rate against busy endpoints running legitimate
  encoded-PowerShell automation has not been measured.
