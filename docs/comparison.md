# Splunk vs. Wazuh — Comparative Results

This is the project's central comparison: the same five scenarios run
against both platforms, side by side, with an honest record of what was
actually validated versus what was only partially tested or not
attempted. Results use four labels as the default — **Validated**,
**Partially validated**, **Not implemented**, **Not tested** — and no
numeric detection-accuracy, precision/recall, or false-positive-rate
figures are invented anywhere in this document. Where a measurement would
be useful but wasn't taken, a repeatable method to take it is described
instead of a made-up number.

One scenario (SOC-005) also uses a fifth, explicitly-scoped label,
**Manually validated**, for a fact that a human confirmed by reading tool
output and log data directly, as distinct from **Validated**, which here
always means an automated rule/alert fired correctly. Using "Validated"
for both would misrepresent a manual finding as something a SIEM rule
caught on its own.

## Results by scenario

| Scenario | Splunk | Wazuh |
|---|---|---|
| SOC-001 — Local account creation | Validated | Validated |
| SOC-002 — File Integrity Monitoring | Not implemented | Validated (Linux, full lifecycle); Validated (Windows, built-in only); Partially validated (custom rule, Linux-only) |
| SOC-003 — SSH brute force (aggregated alert) | Validated | Partially validated — detection logic validated; the `ignore="300"` suppression fix is configured and restart-confirmed but not yet re-validated against a fresh live repeat attack |
| SOC-004 — Encoded PowerShell | Validated | Validated |
| SOC-005 — credential finding (password present in `rockyou.txt`, successful login occurred) | Manually validated | Manually validated |
| SOC-005 — dedicated automated successful-guess detection (a rule distinguishing a successful login from the surrounding failed attempts) | Not implemented | Not implemented |

SOC-005's brute-force *attempt* itself is covered by SOC-003's shared
pipeline (already Validated above under SOC-003) — the two new rows here
are specifically about the weak-password angle, not a re-statement of
SOC-003.

## Capability-by-capability comparison

### Log collection
- **Splunk**: Universal Forwarders on both agent endpoints, configured to
  forward specific Windows Event Log channels and Linux log files.
  Retains all forwarded raw events regardless of whether any detection
  logic matches them.
- **Wazuh**: Native agents on both endpoints. **Only stores/indexes events
  that match a rule** by default — this is an architectural difference
  that directly shaped SOC-004 (raw Sysmon cross-checking was done in
  Splunk specifically because Wazuh wouldn't otherwise retain the
  non-matching baseline events).
- **Verdict**: different models, not a strict better/worse — Splunk gives
  full raw retention at the cost of more storage/forwarder configuration;
  Wazuh's rule-matched-only model is lighter-weight but means "find
  something you didn't think to write a rule for" is harder after the
  fact.

### Detection capabilities
- **Splunk**: every detection in this lab is hand-written SPL — full
  visibility and control, but zero detection content out of the box.
- **Wazuh**: ships with a large built-in ruleset (account-management
  events, authentication events, FIM, vulnerability scanning) that
  required no custom work to get SOC-001's and part of SOC-003's
  detection working.
- **Verdict**: Wazuh had a lower starting cost for common Windows/Linux
  security events; Splunk required more upfront detection-engineering
  effort for the same coverage, but that effort is fully auditable SPL
  rather than vendor-maintained rule XML.

### Custom detection rules
- **Splunk**: 4 custom SPL queries (account creation, brute force,
  encoded PowerShell, dashboard panels), all hand-written for this lab.
- **Wazuh**: 3 custom correlation rules (100100 FIM, 100200 brute-force
  aggregation, 100300 encoded PowerShell), written in XML against Wazuh's
  rule-matching primitives (`if_sid`, `if_matched_sid`, `frequency`,
  `timeframe`, `same_source_ip`, `ignore`).
- **Verdict**: Wazuh's correlation primitives (frequency/timeframe/
  same_source_ip/ignore) let a single rule express multi-event
  correlation declaratively; the equivalent in Splunk required explicit
  SPL aggregation (`bin`, `stats`, `where`). Wazuh's primitives are more
  concise but have less visible failure modes — the 100200 re-fire bug
  was not obvious from reading the rule's XML alone, whereas the SPL's
  5-minute-reschedule behavior is explicit and was immediately
  understood as expected, not a bug.

### Correlation capabilities
Covered above (SOC-003) — Wazuh's rule has native multi-event state
(`frequency`/`timeframe`/`ignore`) but needed a real fix to use it
correctly; Splunk's scheduled-search approach has no persistent
correlation state between runs, which is simpler to reason about but
re-evaluates from scratch every 5 minutes by design.

### File Integrity Monitoring
Wazuh-only in this lab (`syscheck`). Not implemented in Splunk — would
require either a third-party Splunk app or forwarding filesystem-change
events directly, out of scope here. See SOC-002.

### Alert generation
- **Splunk**: scheduled saved searches, "Number of Results > 0" trigger,
  field-based throttling.
- **Wazuh**: rule-based, real-time (as events are processed by the
  manager), with native severity levels and MITRE tagging on many rules.
- **Verdict**: Wazuh's alerting is closer to real-time since it evaluates
  as telemetry arrives; Splunk's is schedule-based (5-minute cron in this
  lab), so detection latency for the Splunk side is bounded by the
  schedule interval, not by how fast the underlying data arrived.

### Alert suppression
- **Splunk**: field-based throttling (`src_ip`, `Account_Name`) on
  scheduled alerts — straightforward, validated working as configured.
- **Wazuh**: required a real bug fix (`ignore="300"`) to get the
  intended single-alert-per-attack behavior (see SOC-003). **Not yet
  re-validated live** post-fix — see the Partially Validated note above.

### Dashboard functionality
- **Splunk**: 4-panel "SOC Lab Overview" dashboard (log sources, Windows
  event codes, top Sysmon processes, Linux sudo activity) — built with
  SPL the analyst wrote and can edit directly.
- **Wazuh**: built-in dashboard (Discover, Vulnerability Detection module,
  per-rule views) — good out-of-the-box visibility into what Wazuh itself
  has already matched, less suited to ad hoc cross-source exploration of
  raw telemetry the way Splunk's SPL-driven dashboard is.

### Integration capabilities
- **Wazuh**: custom integration script (filename `custom-brute-webhook`,
  which is not itself a webhook — see `detections/wazuh/README.md`) wired
  via `ossec.conf`, triggered on rule-ID match, currently appending to a
  local log file only (see `LIMITATIONS.md` for why a real external
  webhook/SOAR endpoint wasn't used).
- **Splunk**: scheduled alerts in this lab are email-capable in principle
  but not configured for real notification delivery, for the same reason
  documented in `LIMITATIONS.md` (no suitable test email account for
  SMTP/app-password setup).
- **Verdict**: neither platform's notification pipeline in this lab
  reaches a real external destination (Slack/Teams/SOAR) — this is an
  explicitly scoped-out piece of both pipelines, not a Wazuh-specific gap.

### Investigation workflow
- **Splunk**: investigation happens by pivoting the same SPL search
  language used for detection — one skill set covers both.
  Both are documented end-to-end in each scenario's "Investigation
  Procedure" section.
- **Wazuh**: investigation happens primarily through the Discover UI
  (`alerts.json`-backed) and, where needed, direct inspection of raw
  `alerts.json` on the manager — used explicitly in SOC-002 to verify the
  full FIM lifecycle rather than trusting the dashboard view alone.

### Resource consumption
Measured only where this lab actually measured it:
- WAZUH-SERVER (manager + indexer + dashboard combined) required a 2GB
  swapfile on a 2 vCPU / 3.7GB VM to avoid soft lockups under combined
  load — a real, observed resource constraint (see
  `docs/troubleshooting.md`, item 4).
- No formal CPU/memory benchmarking (e.g. sustained load testing with
  monitored `vmstat`/`free -h` sampling at fixed intervals) was performed
  for either platform under equivalent load. **Not measured** — a
  repeatable method for a future pass: run an identical sustained log-
  generation workload against both forwarders/agents simultaneously while
  sampling `free -h` and `top`/`vmstat` at a fixed interval (e.g. every
  30s for 10 minutes) on both the Splunk indexer side and the Wazuh
  manager side, and record peak and steady-state memory/CPU for each.

## What this comparison does not claim

- No numeric detection accuracy, precision, recall, or false-positive
  rate is claimed for either platform — none of these were measured, and
  inventing them would misrepresent a single-test-run lab as a controlled
  benchmark.
- No detection-latency measurement (time from attack action to alert
  visible) was taken with instrumented timestamps on both sides; the
  5-minute Splunk scheduling interval versus Wazuh's near-real-time rule
  evaluation is a structural fact of each platform's configuration here,
  not a measured latency comparison.
- "Wazuh required less setup for X" and similar statements above are
  qualitative observations from doing the work, not scored on a
  pre-defined effort metric.
