# SOC-003: SSH Brute Force (Linux)

| | |
|---|---|
| **Platform** | Linux (UBUNTU-AGENT), attacked from Kali |
| **MITRE ATT&CK** | T1110 — Brute Force |
| **Tools involved** | Splunk Enterprise, Wazuh, Hydra |
| **Related scenario** | [SOC-005](SOC-005-weak-password-rockyou.md) (same attack run, weak-password angle) |

## 1. Objective

Validate that both platforms detect a sustained SSH brute-force pattern
against a Linux endpoint, compare their native aggregation capabilities,
and verify a custom Wazuh correlation rule and its downstream local
notification-log integration behave correctly — including finding and
fixing a real correlation-engineering bug discovered during testing.

## 2. Attack Simulation

From Kali (192.168.56.102) against UBUNTU-AGENT (192.168.56.20):

```bash
hydra -l bruteuser2 -P /usr/share/wordlists/rockyou.txt -t 1 -W 2 ssh://192.168.56.20
```

`-t 1 -W 2` was a deliberate throttle: UBUNTU-AGENT is a 2 vCPU / 3.7GB VM
with a prior history of soft lockups under load, so the attack rate was
kept low and `uptime`/`free -h` were checked before and during the run
rather than firing an unconstrained brute force.

Two runs were captured:
- Dec 2, 2026 05:30 — `evidence/SOC-003-ssh-bruteforce/kali_hydra_run1.png`
- Dec 4, 2026 01:13 — `evidence/SOC-003-ssh-bruteforce/kali_hydra_run2.png`

Both found the same valid credential: `bruteuser2 : qwerty`.

## 3. MITRE ATT&CK Mapping

| Technique | Tactic | Source | Tagging |
|---|---|---|---|
| T1110 — Brute Force | Credential Access | Wazuh rule 5710 (per-attempt) + custom rule 100200 (aggregated) | **Mixed** — 5710's tactic grouping is tool-native; T1110 on rule 100200 is analyst-assigned, matching Wazuh's own convention for this technique |

## 4. Required Telemetry

`/var/log/auth.log` on UBUNTU-AGENT, specifically repeated `Failed
password` / `Invalid user` lines from the same source IP within a short
window.

## 5. Splunk Detection Logic

```spl
index=* host="ubuntuwazuhagents" source="/var/log/auth.log" ("Failed password" OR "Invalid user")
| rex field=_raw "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| bin _time span=2m
| stats count by _time, src_ip
| where count>=5
```

What each part does: the base search pulls only the two failed-login log
line shapes from the raw forwarded `auth.log`; `rex` extracts the source
IP from the unstructured text into a field; `bin _time span=2m` buckets
events into 2-minute windows; `stats count by _time, src_ip` counts
attempts per source IP per window; `where count>=5` keeps only buckets
that look like brute force rather than a couple of mistyped passwords.
Scheduled every 5 minutes (cron `*/5 * * * *`) against the last 15
minutes, throttled on `src_ip`. See `detections/splunk/brute-force-ubuntu.spl`.

**Status: Validated.** Confirmed firing 5x against the Dec 4 2026
rockyou.txt test run (`splunk_saved-alert_trigger-history.png`).
Expected behavior: because this search re-aggregates from raw `auth.log`
on every scheduled run rather than maintaining correlation state between
runs, it legitimately re-fires every 5 minutes while the pattern is still
present in the trailing 15-minute window — this is not the same class of
bug as the Wazuh re-fire issue below.

## 6. Wazuh Detection Logic

Five-layer pipeline:

1. **Raw capture** — `/var/log/auth.log` records each failed SSH attempt.
2. **Per-attempt rule 5710** — Wazuh's built-in decoder/rule fires on each
   individual failed login.
3. **Custom aggregation rule 100200** — correlates 5+ hits of rule 5710
   from the same source IP within a 120-second window into a single
   "possible SSH brute force" alert (MITRE T1110). See
   `detections/wazuh/local_rules.xml`.
4. **Independent Splunk correlation** — see above.
5. **Local notification-log integration** — rule 100200 hits are piped
   through a Wazuh integration script (`detections/wazuh/custom-brute-webhook`
   — a filename only; it is not a real webhook, see
   `detections/wazuh/README.md`) that appends the full raw alert JSON to a
   local file, `/var/log/soc_lab_notifications.log`, on WAZUH-SERVER. It
   does not send to any external endpoint, Slack, Teams, or SOAR platform.

**Bug found and fixed — re-fire scaling.** The original rule 100200 used a
pure `frequency`/`timeframe` sliding window with no suppression. Every
failed login after the 5th within the window re-evaluated the match and
fired again, so **one sustained attack produced multiple alerts and
multiple local notification-log entries** — confirmed to scale with
attack duration: 2 fires on the original ~15-second validation run vs.
5-7 fires on the ~2-minute rockyou.txt run (the local notification log's
`firedtimes` field increments 1→5 across the Dec 4 run). **Fixed** by
adding `ignore="300"`
to the rule (5-minute suppression per source IP after a match) — see
`detections/wazuh/local_rules.xml` for the corrected rule and
`docs/troubleshooting.md` for the full before/after.

## 7. Detection Results

| Platform | Result |
|---|---|
| Splunk (correlation alert) | **Validated** — fired 5x on the Dec 4 run, each firing expected/correct for a stateless scheduled search |
| Wazuh (rule 5710, per-attempt) | **Validated** — fires on every individual failed login |
| Wazuh (rule 100200, aggregated, pre-fix) | **Validated with a known bug** — correctly detected the pattern but re-fired 5-7x per attack |
| Wazuh (rule 100200, aggregated, post-fix) | **Partially validated** — the `ignore="300"` fix has not yet been re-run against a live repeat attack to confirm single-fire behavior; see Limitations |
| Local notification-log integration | **Validated** — 7 matching raw JSON entries confirmed in the local notification log for the pre-fix rule (appended to a local file; no external delivery) |

## 8. Evidence

| Layer | Evidence |
|---|---|
| Original short validation run (2 fires) | `wazuh_original-validation_2-hits_mitre-t1110.png` |
| Dec 4 rockyou.txt run, rule 100200 | `wazuh_discover_rule-100200_5-hits_dec4.png` |
| Local notification log, raw JSON (7 matching lines, pre-fix rule) | `wazuh_notification-log_raw-json_7-matches.png` |
| Integration script execution (via sudo, alerts.json) | `wazuh_sudo-exec-integration-script_alerts-json.png` |
| Wazuh Discover, `bruteuser2` events, Dec 4 (46 hits) | `wazuh_discover_bruteuser2_46-hits_dec4.png` |
| Notification-log `tail` showing an earlier 2026-12-02 test entry (empty fields; not rule XML) | `wazuh_notification-log_tail_2026-12-02.png` |
| Splunk raw auth.log events (39 events incl. user create/teardown) | `splunk_raw-auth-log-events_39-events.png` |
| Splunk saved alert trigger history | `splunk_saved-alert_trigger-history.png` |
| Splunk SPL aggregation by src_ip | `splunk_spl_src-ip-aggregation.png` |
| Rule 100200 XML, **pre-fix only** (no `ignore` attribute) | `wazuh_custom-rule-100200_xml.png` |
| Rule 100200 XML, **post-fix** | **No screenshot.** The `ignore="300"` fix is shown only in `detections/wazuh/local_rules.xml` (transcribed from the PDF copy); a screenshot of the deployed rule and a clean manager restart is part of the pending live retest |

## 9. Investigation Procedure

1. Identify the source IP and the targeted account(s) from the Wazuh/Splunk
   alert.
2. Determine whether any attempt succeeded (check for a subsequent
   successful login, e.g. Wazuh rule 5715/5501-class events, from the same
   source IP) — a failed brute force and a *successful* one require very
   different response urgency.
3. Check whether the source IP is expected (internal test traffic, in this
   lab's case) or external/unexpected.
4. Cross-reference with [SOC-005](SOC-005-weak-password-rockyou.md) if a
   credential was in fact guessed, since that changes the finding from
   "attempted" to "account compromised."

## 10. False-Positive Considerations

- A legitimate user repeatedly mistyping their password could trigger
  rule 100200 and the Splunk alert at a low multiple of the threshold
  (5 attempts/120s) — the threshold was chosen for this lab's
  demonstration, not validated against real user mistype-rate baselines.
- `same_source_ip` in rule 100200 means a distributed brute force (many
  source IPs, low attempts each) would not aggregate under this rule and
  would only show as individual rule 5710 hits — a documented detection
  gap, not a false positive, but relevant to interpreting "no alert" as
  "no brute force."

## 11. Recommended Response

- Block or rate-limit the source IP at the firewall/security-group level.
- If any attempt succeeded (see SOC-005): treat the account as compromised
  — force a password reset, review the account's subsequent activity for
  unauthorized use, and rotate any credentials that account had access to.
- If no attempt succeeded: monitor the source IP for continued activity;
  no credential rotation required.

## 12. Limitations

- **Open item, not fully resolved:** some local notification-log entries
  from the Dec 4 repeat test are attributed to `bruteuser` rather than
  `bruteuser2`
  (the actual Hydra target for that run). Most likely cross-talk from an
  earlier `bruteuser` account not fully cleaned up before the repeat test
  (see the `userdel`/`useradd` lines visible in
  `splunk_raw-auth-log-events_39-events.png`). Flagged explicitly rather
  than silently resolved.
- The `ignore="300"` fix for rule 100200 has been verified by XML
  inspection and a clean `wazuh-manager` restart, but **has not yet been
  re-validated against a fresh live repeat attack** to directly confirm it
  now produces exactly one alert per sustained attack rather than N. This
  is called out as "partially validated" above rather than claimed as
  fully proven.
- The 300-second suppression window is a judgment call for this lab's
  traffic patterns, not a value tuned against real baseline attack-duration
  data.

## Tool comparison

| | Splunk | Wazuh |
|---|---|---|
| Per-attempt visibility | Yes (raw log) | Yes (rule 5710) |
| Built-in aggregation | No — required hand-written SPL | Yes — `frequency`/`timeframe`/`same_source_ip` primitives |
| Automated response/notification | Scheduled alert only | Alert + integration script (local notification-log append, not an external webhook) |
| Re-fire behavior | Re-evaluates every 5 min (expected, by design) | Required explicit `ignore` fix to avoid N alerts per attack |
