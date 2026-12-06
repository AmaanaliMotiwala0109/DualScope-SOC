# SOC-005: Weak/Common Password Exposure (rockyou.txt)

| | |
|---|---|
| **Platform** | Linux (UBUNTU-AGENT) |
| **MITRE ATT&CK** | T1110.001 — Brute Force: Password Guessing (shared with SOC-003) |
| **Tools involved** | Hydra, rockyou.txt |
| **Related scenario** | [SOC-003](SOC-003-ssh-bruteforce.md) (full detection pipeline for the same attack run) |

## 1. Objective

Document a specific finding — that a test account's password was present
in `rockyou.txt`, a well-known, publicly leaked password list — as a
*credential hygiene* finding distinct from the brute-force *detection*
finding already covered in SOC-003, using the same attack run.

## 2. Attack Simulation

```
hydra -l bruteuser2 -P /usr/share/wordlists/rockyou.txt -t 1 -W 2 ssh://192.168.56.20
...
[22][ssh] host: 192.168.56.20   login: bruteuser2   password: qwerty
```

`qwerty` was found within the first handful of entries in `rockyou.txt`.
The attack mechanics, throttling rationale, and full detection pipeline
are documented once in [SOC-003](SOC-003-ssh-bruteforce.md) rather than
duplicated here — this page cross-references that evidence and focuses
only on what the successful guess means.

**Important framing:** this result shows that **one specific test account
in this lab environment had a password present on a leaked-credential
list** — it is a finding about that account's credential hygiene, not a
general password-policy audit tool or a measurement of the endpoint's
overall password strength. Hydra against a single account with a single
wordlist does not test password complexity rules, lockout policy, or any
other account's credentials.

## 3. MITRE ATT&CK Mapping

| Technique | Tactic | Source | Tagging |
|---|---|---|---|
| T1110.001 — Brute Force: Password Guessing | Credential Access | Shared detection pipeline with SOC-003 | **Analyst-assigned** — narrower sub-technique than the parent T1110 used for SOC-003's detection rules |
| T1078 — Valid Accounts (post-compromise framing: the guessed credential is now a valid, usable account credential) | Defense Evasion, Persistence, Privilege Escalation, Initial Access | Analyst framing, not a specific tool alert | **Analyst-assigned** |

## 4. Required Telemetry

Same as SOC-003 — `/var/log/auth.log` failed/successful SSH login entries.
No separate telemetry source is needed for the weak-password angle itself;
the finding comes from the Hydra tool output identifying which attempt
succeeded, cross-referenced against the same log stream SOC-003 analyzes.

## 5. Splunk Detection Logic

Not a separate detection — covered by the same SPL described in
[SOC-003](SOC-003-ssh-bruteforce.md#5-splunk-detection-logic). This
scenario does not add new Splunk logic; it reinterprets the same evidence.

## 6. Wazuh Detection Logic

Not a separate detection — covered by the same custom rule 100200
described in [SOC-003](SOC-003-ssh-bruteforce.md#6-wazuh-detection-logic).

## 7. Detection Results

This scenario has two separate things that can be "detected," and they are
not at the same level of maturity. Conflating them would overstate what
either platform actually does here, so they're reported as two separate
rows rather than one blanket status:

| What | Splunk | Wazuh |
|---|---|---|
| **Underlying credential finding** — that `bruteuser2`'s password (`qwerty`) is present in `rockyou.txt` and a successful login occurred | **Manually validated** — the successful-login line is present in the raw `auth.log` capture ingested by Splunk, and was manually identified and cross-referenced against Hydra's own output | **Manually validated** — same underlying log event is available to the Wazuh agent/manager; identified the same way, manually |
| **Dedicated automated successful-guess detection** — a rule/alert that specifically flags "failed logins from a source IP, followed by a successful login from that same source IP" | **Not implemented** | **Not implemented** |

Both platforms **do** detect the *brute-force attempt* itself, through the
shared SOC-003 pipeline (Splunk's scheduled correlation search, Wazuh rule
100200) — that part is genuinely validated and is not in question here.
What is **not** implemented on either platform is a rule that specifically
distinguishes a *successful* guess from the surrounding failed attempts.
The successful-login fact in this scenario was established by manually
reading Hydra's own output and cross-referencing the raw log stream, not
by an automated alert on either SIEM. Describing that manual
cross-reference as a "validated detection" would overstate what either
platform's rule logic actually does — it is evidence a human analyst
found, not an alert a machine raised. A production-grade version of this
detection would add a specific rule for "failed logins from a source IP
followed by a successful login from the same source IP within the same
window," which neither platform has in this lab.

## 8. Evidence

- `evidence/SOC-005-weak-password/kali_hydra_qwerty-found_run1.png`
- `evidence/SOC-005-weak-password/kali_hydra_qwerty-found_run2.png`
- Cross-reference: `evidence/SOC-003-ssh-bruteforce/splunk_raw-auth-log-events_39-events.png`
  (contains the successful-login line for the same run)

## 9. Investigation Procedure

1. Confirm from Hydra's output (or the raw auth log's one successful
   login line among many failures) which specific credential succeeded.
2. Treat the account as compromised from the moment of that successful
   login, regardless of whether it was "just a test."
3. Check the account's subsequent activity (what it accessed, whether it
   was used to pivot) — in this lab, confirmed via INC-001-style follow-up
   that no privilege escalation occurred.
4. Separately report the brute-force *attempt* (SOC-003) and the
   credential *compromise* (this scenario) — they warrant different
   remediation.

## 10. False-Positive Considerations

Not applicable in the usual sense — a successful login with a guessed
credential is not a false positive by definition. The relevant caution is
the opposite: **under-detection**. As noted in section 7, this lab's
current rules do not specifically flag "a brute force attempt that
succeeded" as a distinct, higher-severity event from "a brute force
attempt that is ongoing." An analyst relying solely on the aggregated
alert could miss that one of the attempts actually worked.

## 11. Recommended Response

- Immediately rotate the compromised account's credentials.
- Enforce a password policy that rejects passwords present on known
  leaked-credential lists (e.g. checking new passwords against
  `rockyou.txt`-derived deny-lists or a service like Have I Been Pwned's
  Pwned Passwords API at account-creation/change time).
- Review whether the account had any sensitive access that should be
  considered exposed for the period the credential was weak.

## 12. Limitations

- This finding is specific to one test account in a lab environment with
  one wordlist; it does not represent a comprehensive password-strength
  audit of the environment.
- As noted above, no automated alert in this lab distinguishes a
  successful guess from the surrounding failed attempts — this was
  identified manually from tool output, not flagged by either SIEM.

## Analyst takeaway

A successful brute-force detection and a weak-password finding are two
different things a SOC analyst should report separately, even when they
come from the same raw event stream: the detection alert says "someone is
guessing passwords against this host"; the weak-password finding says
"and one of our accounts would have let them in." The remediation for each
differs — the first is network/IDS-level (block source, rate-limit), the
second is identity/policy-level (enforce a password policy that rejects
leaked-list passwords at account creation/change time).
