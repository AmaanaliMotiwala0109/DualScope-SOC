# Demo Workflow — 10–15 Minute Interview Walkthrough

A scripted path through this project for a technical interview or
portfolio review. Each step names what to say and which existing evidence
file to have open — nothing here requires live access to the lab; every
step points at a screenshot, file, or doc already in this repo.

Suggested total time: 10–15 minutes. Steps are ordered so the story builds
(architecture → telemetry → detections → a bug found and fixed →
limitations), which is also a reasonable structure for a written summary
if asked to describe the project instead of walking through it live.

---

## Step 1 — Explain the architecture (~1.5 min)

Open: `docs/images/dualscope-architecture.png`

Say: "This is a home lab comparing Splunk Enterprise and Wazuh — same
attacks, same two endpoints, both tools watching at once. HOST runs
Splunk's indexer and has dashboard access to Wazuh; WAZUH-SERVER runs the
Wazuh manager, indexer, and dashboard together; UBUNTU-AGENT and WIN-VM
each run both a Wazuh agent and a Splunk forwarder; Kali is the attacker,
used only for controlled testing."

Have ready if asked about scale: `docs/architecture.md` — note the 2 vCPU
/ 3.7GB resource constraint and the swapfile fix, since resource
constraints are a real operational detail interviewers ask about.

## Step 2 — Show Splunk receiving endpoint telemetry (~1.5 min)

Open: `evidence/setup/splunk_dashboard_log-sources-by-host-sourcetype.png`

Say: "This panel confirms both forwarders are actually delivering data —
Windows Security/Sysmon from WIN-VM, auth.log/syslog from UBUNTU-AGENT.
This was also the first thing I checked whenever a later search returned
zero results, to rule out a forwarding problem before assuming the
detection logic was wrong."

## Step 3 — Show Wazuh receiving endpoint telemetry (~1.5 min)

Open: `evidence/SOC-002-file-integrity-monitoring/wazuh_discover_linux-syscheck-events.png`
(or any Discover-view screenshot showing live agent events)

Say: "Same idea on the Wazuh side — confirming the agent is actually
reporting before trusting any rule's results. One architectural fact that
tripped me up early: Wazuh only stores events that match a rule, unlike
Splunk, which indexes everything forwarded. That's why I cross-checked
raw Sysmon telemetry in Splunk for the PowerShell scenario — to confirm
data was really arriving, independent of whether a given Wazuh rule
matched it."

## Step 4 — Demonstrate one Windows detection (~2 min)

Open: `evidence/SOC-004-encoded-powershell/wazuh_discover_rule-100300_hit.png`
and `evidence/SOC-004-encoded-powershell/splunk_sysmon-event1_encoded-cmd_parent-cmdexe_5-events.png`

Say: "This is `cmd.exe` spawning `powershell.exe` with a base64-encoded
command — a classic LOLBin pattern, and a behavioral detection rather than
a hash or filename match. Wazuh catches it with a custom rule I wrote
(100300); Splunk independently confirms the same telemetry with its own
SPL. I also had to fix a false-positive issue here — an earlier version
matched any process with 'powershell' in the name, including
`splunk-powershell.exe`, before I switched to exact field matching."

Full writeup: `scenarios/SOC-004-encoded-powershell.md`.

## Step 5 — Demonstrate one Linux detection (~2 min)

Open: `evidence/SOC-003-ssh-bruteforce/wazuh_discover_rule-100200_5-hits_dec4.png`

Say: "SSH brute force against UBUNTU-AGENT from Kali using Hydra, with
rockyou.txt — throttled deliberately, since this VM has a history of soft
lockups under load. Wazuh aggregates repeated failed logins from one
source into a single rule (100200); Splunk independently re-derives the
same pattern with SPL. The actual password found, `qwerty`, is documented
separately as a credential-hygiene finding in SOC-005, since 'an attack
was attempted' and 'an account would have let them in' are two different
things worth reporting separately."

## Step 6 — Explain a custom Wazuh rule (~1.5 min)

Open: `detections/wazuh/local_rules.xml` (rule 100200)

Say: "Here's the actual rule. `if_matched_sid` references Wazuh's
built-in per-attempt rule 5710; `same_source_ip` and
`frequency`/`timeframe` aggregate 5+ hits within 120 seconds. The
`ignore="300"` is the fix I'll get to in a minute."

## Step 7 — Show a Splunk alert (~1.5 min)

Open: `evidence/SOC-003-ssh-bruteforce/splunk_saved-alert_trigger-history.png`
and `detections/splunk/brute-force-ubuntu.spl`

Say: "This saved search runs every 5 minutes, re-aggregating the last 15
minutes of auth.log — `rex` pulls the source IP out of unstructured text,
`bin`/`stats` buckets and counts attempts, `where count>=5` is the
threshold. It correctly re-fires every 5 minutes while the pattern is
still in its window — that's expected for a stateless scheduled search,
not a bug, which is a useful contrast to the Wazuh issue."

## Step 8 — Walk through an incident report (~2 min)

Open: `incidents/INC-002-vulnerability-scan-burst.md`

Say: "This one's a good example of not taking a number at face value. The
raw scan showed 43 critical and 1,143 high findings — alarming on its
face. Digging in, that count was inflated by counting the same CVEs
against multiple installed kernel package variants, not 43 independent
issues. I also deliberately didn't give this a MITRE ATT&CK mapping — it's
a vulnerability finding, not an observed attack technique, and I think
forcing a mapping onto everything is a common mistake in junior write-ups."

## Step 9 — Explain a detection bug and how it was fixed (~2 min)

Open: `scenarios/SOC-003-ssh-bruteforce.md` (section 6, "Bug found and
fixed") and `detections/wazuh/local_rules.xml`

Say: "The original rule 100200 had no suppression — every attempt past
the 5th threshold re-fired the rule, so one sustained attack produced 5-7
separate alerts and separate entries in the local notification log,
scaling with attack duration. I fixed it with `ignore="300"`, a 5-minute
per-source-IP suppression window, confirmed via a clean manager restart.
I'll also be upfront that I haven't re-run a live attack against the fixed
rule yet to directly confirm it now produces exactly one alert — that's a
documented next step, not something I'm claiming is proven."

This is a good moment to mention the notification integration too: "Rule
100200 hits also trigger a custom integration script that appends the
alert JSON to a local log file on the Wazuh manager — it's named
`custom-brute-webhook`, but I want to be precise that it's not an actual
webhook; it doesn't call out to Slack, Teams, or anything external. The
script itself went through several failed, more complex versions before I
simplified it to something that couldn't be corrupted by shell quoting
issues over SSH."

## Step 10 — Discuss limitations and improvements (~1.5 min)

Open: `LIMITATIONS.md` and the "Future Improvements" section of `README.md`

Say: "This is a lab, not a production deployment, and I'd rather be
specific about that than imply otherwise: no SOAR/ticketing integration,
no external webhook delivery despite the script's name, attack traffic
was throttled for VM stability, and there's one evidence discrepancy I
haven't fully root-caused — an account-name mismatch in part of the
brute-force local notification log — that I flagged rather than quietly
fixed.
Next steps I've identified: re-validating the suppression fix live, adding
a rule that specifically flags a successful credential guess instead of
just the attempt pattern, and getting an actual measured resource-usage
comparison between the two platforms instead of just the one constraint I
observed."

---

## If time is short (5-minute version)

Steps 1, 4 or 5 (pick one detection), 9 (the bug/fix), 10 (limitations).
This covers architecture, one concrete detection, honest engineering
(found-and-fixed a real bug), and scope awareness — the combination most
likely to matter in a short interview slot.
