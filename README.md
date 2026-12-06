# DualScope SOC

**A Comparative Detection Engineering Platform — Splunk Enterprise vs. Wazuh**

A home-lab SOC built to practice and demonstrate SOC Analyst L1 skills:
standing up two SIEM/XDR stacks side by side, generating real attack and
account-management activity against the same endpoints, writing and
debugging custom detection rules against real evidence, and documenting
all of it — including what broke — the way an analyst would hand work off
for review.

> **Evidence policy.** A detection in this repository is called
> *Validated* only when a screenshot or raw log in [`evidence/`](evidence/)
> supports it. The three presentation graphics in the
> [Visual Overview](#4-visual-overview) are **conceptual illustrations, not
> Splunk or Wazuh screenshots**, and are never used as proof of a result.
> One item is still open: Wazuh rule 100200's `ignore="300"` suppression
> fix is configured but **has not yet been re-tested against a fresh live
> attack** (see [Detection Results](#9-detection-results)).

## 1. Project Overview

Most portfolio SIEM projects show one tool, working, once. This project
runs **Splunk Enterprise** and **Wazuh** against the same five attack and
account-activity scenarios on the same two endpoints, so detection logic,
coverage gaps, and fixes are directly comparable between platforms rather
than described in isolation. Two real detection-engineering bugs were
found during testing and fixed in the rule logic itself, not just noted as
known issues — see [Custom Detection Rules](#11-custom-detection-rules).

## 2. Key Capabilities

- Dual-stack telemetry pipeline (Splunk + Wazuh) from the same Windows and
  Linux endpoints
- 5 documented detection scenarios spanning account management, file
  integrity, brute force, and behavioral (LOLBin) detection
- 3 custom Wazuh correlation rules and 4 custom Splunk SPL detections,
  each with a full investigation, false-positive, and response writeup
- A working custom Wazuh integration script that writes matching alerts
  to a local notification log file (not an external webhook/Slack/Teams/
  SOAR delivery — see
  [`detections/wazuh/README.md`](detections/wazuh/README.md) for exact
  terminology)
- 2 incident reports written to a professional SOC IR structure
- A side-by-side platform comparison with an explicit Validated /
  Partially Validated / Not Implemented / Not Tested results matrix
- A documented, searchable troubleshooting log of every real
  infrastructure problem hit while building this (16 entries)

## 3. Architecture

![DualScope SOC architecture overview](docs/images/dualscope-architecture-simple.png)

This is the simplified view. For the full detailed diagram (every
telemetry source, the rule-100200 integration pipeline, and the complete
`<ossec_config>`-level data flow), see
[`docs/images/dualscope-architecture.png`](docs/images/dualscope-architecture.png)
and [`docs/architecture.md`](docs/architecture.md).

| Host | Role | OS |
|---|---|---|
| **HOST** | Splunk Enterprise (indexer/search), Wazuh dashboard access | Windows (physical) |
| **WAZUH-SERVER** | Wazuh manager + indexer + dashboard (all-in-one) | Ubuntu (VM) |
| **UBUNTU-AGENT** | Wazuh agent, Splunk Universal Forwarder | Ubuntu (VM), 192.168.56.20 |
| **WIN-VM** | Wazuh agent + Sysmon, Splunk Universal Forwarder | Windows 10 (VM) |
| **Kali** | Attacker (controlled testing only) | Kali Linux (VM), 192.168.56.102 |

Networks: `192.168.56.0/24` (VirtualBox host-only, all hosts) and
`192.168.100.0/24` (internal network, WAZUH-SERVER ↔ UBUNTU-AGENT).

## 4. Visual Overview

The three graphics below summarise the design and workflow. They are
**conceptual illustrations produced with an AI image tool**, not captures
from the lab. They contain no real Splunk or Wazuh output and are not
evidence that any detection fired. Where they simplify the lab (for
example, they show Kali launching every simulation, whereas only the SSH
brute force came from Kali), the differences are listed in
[`docs/visual-overview.md`](docs/visual-overview.md), which also carries
the full captions.

| Kind of image | Location | Evidence? |
|---|---|---|
| Conceptual illustrations (the three below) | `docs/images/` | No |
| **Accurate architecture diagrams** (Graphviz, rendered from `.dot` sources; use these for topology) | `docs/images/dualscope-architecture*.{png,svg,dot}` | No, they describe the design |
| **Real Splunk / Wazuh / terminal screenshots** | [`evidence/`](evidence/) | **Yes** |

**Platform overview** *(conceptual)* —
[full size](docs/images/dualscope-platform-overview.png)

![DualScope SOC platform overview: Splunk capabilities, shared analysis workspace, Wazuh capabilities](docs/images/dualscope-platform-overview.png)

**End-to-end SIEM workflow architecture** *(conceptual)* —
[full size](docs/images/dualscope-siem-workflow-architecture.png)

![DualScope SOC end-to-end workflow from attack simulation to SOC investigation](docs/images/dualscope-siem-workflow-architecture.png)

**SOC incident investigation lifecycle** *(conceptual)* —
[full size](docs/images/dualscope-soc-investigation-lifecycle.png)

![SOC incident investigation lifecycle in six stages](docs/images/dualscope-soc-investigation-lifecycle.png)

## 5. Technology Stack

Splunk Enterprise, Splunk Universal Forwarder, Wazuh (manager / indexer /
dashboard, all-in-one) + Wazuh agent, Sysmon, auditd, Hydra, rockyou.txt,
VirtualBox.

## 6. Lab Environment

Resource-constrained by design: WAZUH-SERVER and UBUNTU-AGENT run as 2
vCPU / 3.7 GB VMs. WAZUH-SERVER needed a 2GB swapfile to avoid soft
lockups running manager + indexer + dashboard together — a real
constraint, documented and fixed rather than hidden. Attack traffic was
deliberately throttled and checked against `uptime`/`free -h` rather than
run at full, realistic attacker speed. Full scope notes:
[`LIMITATIONS.md`](LIMITATIONS.md).

## 7. Attack Simulation

All activity is controlled test activity inside an isolated VirtualBox
lab, against machines owned by the lab operator. Do not run any of it
against systems you do not own or have written permission to test.

| Scenario | Simulated activity | Launched from | Target |
|---|---|---|---|
| SOC-001 | `net user soctest002 <password> /add` (local account creation) | Lab operator, on the endpoint | WIN-VM |
| SOC-002 | Create, modify and delete a test file in a monitored folder (`/opt/soclab_fim/`, `C:\soclab_fim\`) | Lab operator, on each endpoint | UBUNTU-AGENT, WIN-VM |
| SOC-003 | `hydra -l bruteuser2 -P /usr/share/wordlists/rockyou.txt -t 1 -W 2 ssh://192.168.56.20` (SSH brute force, throttled) | Kali, 192.168.56.102 | UBUNTU-AGENT, 192.168.56.20 |
| SOC-004 | `cmd.exe /c powershell.exe -enc <base64-encoded-command>` | Lab operator, on the endpoint | WIN-VM |
| SOC-005 | Same Hydra run as SOC-003, analysed for the weak-password finding (`bruteuser2` / `qwerty`, a test account) | Kali | UBUNTU-AGENT |

Only the SSH brute force is a network attack from Kali; the other
scenarios are operator-run test commands on the endpoints themselves. The
Hydra runs are deliberately throttled (`-t 1 -W 2`) for VM stability, so
they are slower than a real attack (see [`LIMITATIONS.md`](LIMITATIONS.md)).
Exact commands per scenario are in each `evidence/*/REPRODUCE.md`.

## 8. Detection Scenarios

| ID | Scenario | Platform | MITRE ATT&CK | Splunk | Wazuh |
|---|---|---|---|---|---|
| [SOC-001](scenarios/SOC-001-local-account-creation.md) | Local account creation | Windows | T1136.001 | Validated | Validated |
| [SOC-002](scenarios/SOC-002-file-integrity-monitoring.md) | File Integrity Monitoring | Linux + Windows | Not mapped — controlled test activity, not observed adversary behavior (see `docs/mitre-mapping.md`) | Not implemented | Validated (fixed mid-project) |
| [SOC-003](scenarios/SOC-003-ssh-bruteforce.md) | SSH brute force | Linux | T1110 | Validated | Partially validated (fix applied, not yet re-tested live) |
| [SOC-004](scenarios/SOC-004-encoded-powershell.md) | Encoded PowerShell (LOLBin) | Windows | T1059.001, T1027 | Validated | Validated |
| [SOC-005](scenarios/SOC-005-weak-password-rockyou.md) | Weak/common password exposure | Linux | T1110.001 | Credential finding: manually validated; dedicated successful-guess alert: not implemented | Credential finding: manually validated; dedicated successful-guess alert: not implemented |

Each scenario doc follows the same structure: objective, attack
simulation, MITRE mapping, required telemetry, detection logic per
platform, detection results, evidence, investigation procedure,
false-positive considerations, recommended response, and limitations.

## 9. Detection Results

Summary of the matrix in [`docs/comparison.md`](docs/comparison.md), which
holds the authoritative wording. Labels: **Validated** means an automated
rule or alert fired and is backed by evidence in `evidence/`;
**Manually validated** means a human confirmed it from tool output and logs
(not a SIEM alert); **Partially validated**, **Not implemented** and
**Not tested** mean exactly that.

| Scenario | Splunk | Wazuh | Key evidence |
|---|---|---|---|
| SOC-001 account creation | Validated | Validated (built-in rule 60109) | [`splunk_eventcode-4720.png`](evidence/SOC-001-account-creation/splunk_eventcode-4720.png), [`wazuh_rule-60109.png`](evidence/SOC-001-account-creation/wazuh_rule-60109.png) |
| SOC-002 file integrity monitoring | Not implemented | Validated on Linux (full lifecycle) and on Windows (built-in rules only); custom rule 100100 is Linux-only and recorded as partially validated in `comparison.md` | [`wazuh_rule-100100_hit.png`](evidence/SOC-002-file-integrity-monitoring/wazuh_rule-100100_hit.png), [`wazuh_rule-554_windows-fim.png`](evidence/SOC-002-file-integrity-monitoring/wazuh_rule-554_windows-fim.png) |
| SOC-003 SSH brute force | Validated (alert fired 5x on the 4 Dec 2026 run) | Rule 5710 validated; rule 100200 validated **before** the fix (re-fired 5-7x per attack); **after** the fix: **partially validated, live retest pending** | [`splunk_saved-alert_trigger-history.png`](evidence/SOC-003-ssh-bruteforce/splunk_saved-alert_trigger-history.png), [`wazuh_discover_rule-100200_5-hits_dec4.png`](evidence/SOC-003-ssh-bruteforce/wazuh_discover_rule-100200_5-hits_dec4.png) |
| SOC-004 encoded PowerShell | Validated | Validated (custom rule 100300) | [`splunk_sysmon-event1_encoded-cmd_parent-cmdexe_5-events.png`](evidence/SOC-004-encoded-powershell/splunk_sysmon-event1_encoded-cmd_parent-cmdexe_5-events.png), [`wazuh_discover_rule-100300_hit.png`](evidence/SOC-004-encoded-powershell/wazuh_discover_rule-100300_hit.png) |
| SOC-005 weak password | Credential finding manually validated; automated successful-guess alert not implemented | Same | [`kali_hydra_qwerty-found_run1.png`](evidence/SOC-005-weak-password/kali_hydra_qwerty-found_run1.png) |

**Open validation item: Wazuh rule 100200 live suppression retest.** The
original rule re-fired 5-7 times per sustained attack. The fix,
`ignore="300"`, is present in the rule file
([`detections/wazuh/local_rules.xml`](detections/wazuh/local_rules.xml)),
confirmed by XML inspection and a clean manager restart. It has **not** been
re-run against a fresh live attack, so the claim that it now produces one
alert and one notification-log entry per attack is **unproven**. Procedure
to close it: [`docs/release-checklist.md`](docs/release-checklist.md#rule-100200-live-retest).

No accuracy, precision, recall, false-positive-rate or latency figures are
claimed anywhere in this repository.

## 10. Splunk vs. Wazuh Comparison

Full capability-by-capability comparison (log collection, detection
capability, correlation, FIM, alerting/suppression, dashboards,
integrations, investigation workflow, resource use) and the complete
results matrix: [`docs/comparison.md`](docs/comparison.md).

No detection-accuracy, precision/recall, or false-positive-rate numbers
are claimed anywhere in this project — where something wasn't measured,
the comparison says so and describes a repeatable method instead of
inventing a figure.

## 11. Custom Detection Rules

**Wazuh** (`detections/wazuh/`): 3 custom correlation rules.

- **Rule 100100** (Linux FIM) — a real bug was found and fixed: the
  original rule only matched file *modification*, missing file
  *creation* entirely. Fixed by adding the missing sid to the rule.
- **Rule 100200** (SSH brute-force aggregation) — a real bug was found
  and fixed: the original rule re-fired 5-7 times per single sustained
  attack. Fixed with a suppression window (`ignore="300"`), confirmed by
  XML inspection and a clean manager restart — **not yet re-validated
  against a fresh live attack**, called out honestly rather than claimed
  as proven.
- **Rule 100300** (encoded PowerShell from cmd.exe) — behavioral (IOA)
  detection using anchored field matching, after an earlier
  substring-matching approach produced false positives.

**Splunk** (`detections/splunk/`): 4 custom SPL detections plus a 4-panel
dashboard. Full query-by-query, beginner-friendly explanation of what each
one detects and why: [`docs/splunk-detection-logic.md`](docs/splunk-detection-logic.md).

## 12. Incident Investigation Examples

- [INC-001](incidents/INC-001-local-account-creation.md) — local account
  creation, triaged and closed benign.
- [INC-002](incidents/INC-002-vulnerability-scan-burst.md) — a
  vulnerability-scan finding burst (43 critical / 1,143 high raw CVE
  count), investigated to show the count was inflated by duplicate
  package matching rather than taken at face value, and deliberately
  **not** given a MITRE ATT&CK mapping, since it's a vulnerability
  finding, not an observed attack technique.

Both follow a consistent professional IR structure (incident ID, alert
source, detection rule, severity/priority, summary, triage, evidence,
timeline, findings, scope/impact, false-positive assessment, containment
and remediation recommendations, escalation decision, final disposition).

## 13. Screenshots and Evidence

Every scenario and incident has its own folder under
[`evidence/`](evidence/) with command output, screenshots from both
tools, and — where applicable — the raw alert JSON itself, not just a
screenshot of it. Each evidence folder has its own `REPRODUCE.md`.

## 14. Installation and Configuration

This repository holds the detections, documentation and evidence. It does
not contain installers, VM images, Splunk `inputs.conf` / `outputs.conf`
files, or pinned product versions; the platforms themselves are installed
from their vendors' documentation. What follows is what this project
documents and used.

**Lab prerequisites** (details in [`docs/architecture.md`](docs/architecture.md)):

- VirtualBox with a host-only network `192.168.56.0/24` and an internal
  network `192.168.100.0/24` (WAZUH-SERVER and UBUNTU-AGENT).
- A Windows host running Splunk Enterprise and listening on port 9997,
  with an inbound firewall rule for 9997 scoped to `192.168.56.0/24`
  (without it the forwarders time out, see troubleshooting entry 1).
- WAZUH-SERVER: Ubuntu with Wazuh manager, indexer and dashboard
  (all-in-one) and a 2 GB swapfile on a 2 vCPU / 3.7 GB VM
  (troubleshooting entry 4).
- UBUNTU-AGENT: Wazuh agent, Splunk Universal Forwarder, `auditd`
  (needed for SOC-004's supporting evidence, entry 11).
- WIN-VM: Wazuh agent, Sysmon, Splunk Universal Forwarder. The forwarder
  service account `NT SERVICE\SplunkForwarder` must be in *Event Log
  Readers*, and the service restarted afterwards (entry 2).
- Kali Linux with Hydra and `rockyou.txt`, on the host-only network.

**Wazuh custom rules and integration** (run as root on WAZUH-SERVER; full
notes in [`detections/wazuh/README.md`](detections/wazuh/README.md)):

```bash
cd detections/wazuh
cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak   # existing rules may be overwritten
cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak
cp local_rules.xml /var/ossec/etc/rules/local_rules.xml
cp custom-brute-webhook /var/ossec/integrations/custom-brute-webhook
chown root:wazuh /var/ossec/integrations/custom-brute-webhook
chmod 750 /var/ossec/integrations/custom-brute-webhook
# paste ossec.conf.integration-block.xml inside <ossec_config> in /var/ossec/etc/ossec.conf
systemctl restart wazuh-manager && systemctl status wazuh-manager
```

`local_rules.xml` and `ossec.conf.integration-block.xml` were transcribed
from the PDF copies kept beside them; diff against the live files before
relying on them (provenance is in the file headers). Linux FIM also needs
the `<directories realtime="yes" check_all="yes">/opt/soclab_fim</directories>`
entry in the agent's `ossec.conf` (see SOC-002's `REPRODUCE.md`).

**Splunk saved searches and dashboard**: the queries are in
[`detections/splunk/`](detections/splunk/); each file's header gives the
schedule (`*/5 * * * *`, last 15 minutes), trigger (results > 0) and
throttle field. Create them in Splunk as saved searches / dashboard panels.
The searches contain this lab's host names (`DESKTOP-L3EG03R`,
`ubuntuwazuhagents`); **replace them with your own**.

## 15. Reproduction Instructions

1. Build the lab per [Installation and Configuration](#14-installation-and-configuration)
   and confirm telemetry reaches both platforms before attacking (the
   Splunk "log sources" panel; Wazuh Discover for the agent).
2. Pick a scenario and follow its `REPRODUCE.md`:
   [SOC-001](evidence/SOC-001-account-creation/REPRODUCE.md),
   [SOC-002](evidence/SOC-002-file-integrity-monitoring/REPRODUCE.md),
   [SOC-003](evidence/SOC-003-ssh-bruteforce/REPRODUCE.md),
   [SOC-004](evidence/SOC-004-encoded-powershell/REPRODUCE.md),
   [SOC-005](evidence/SOC-005-weak-password/REPRODUCE.md),
   [INC-002](evidence/INC-002-vuln-scan/REPRODUCE.md).
3. Check `uptime` and `free -h` before any Hydra run and keep it throttled.
4. Compare your alerts with the scenario write-up and with
   [`docs/comparison.md`](docs/comparison.md). Your results will differ in
   timing and counts; do not copy this project's status labels without your
   own evidence.
5. To close the open item, run the
   [rule 100200 live retest](docs/release-checklist.md#rule-100200-live-retest).

Architecture and network prerequisites: [`docs/architecture.md`](docs/architecture.md).

## 16. Limitations

Full scope notes, including what's deliberately out of scope (SOAR/
ticketing integration, the parked WinRM brute-force scenario) and one open
item that was flagged rather than silently resolved (an account-attribution
discrepancy in one piece of SOC-003's evidence): [`LIMITATIONS.md`](LIMITATIONS.md).

## 17. Future Improvements

- Re-validate the rule 100200 suppression fix against a fresh live
  repeat attack (currently configured and restart-confirmed, not yet
  re-tested).
- Add a dedicated "failed logins followed by a successful login from the
  same source" rule, so a successful credential guess (SOC-005) is
  flagged distinctly from the surrounding failed attempts rather than
  requiring manual cross-referencing.
- Extend custom rule 100100-style path-scoped FIM coverage to the Windows
  endpoint (currently relies on Wazuh's built-in rules only).
- Tune the 100200 suppression window and the brute-force thresholds
  against measured baseline traffic rather than lab judgment calls.
- Run the resource-consumption methodology described in
  `docs/comparison.md` to get an actual measured CPU/memory comparison
  between the two platforms under equivalent load.

## 18. Demo Walkthrough

A scripted 10–15 minute interview walkthrough of this project, with
specific evidence files to show at each step:
[`docs/demo-workflow.md`](docs/demo-workflow.md).

## Documentation Index

- [`docs/architecture.md`](docs/architecture.md) — hosts, networks, resource constraints
- [`docs/visual-overview.md`](docs/visual-overview.md) — the three presentation graphics, captions, and how they differ from the documented lab
- [`docs/comparison.md`](docs/comparison.md) — full Splunk vs. Wazuh comparison and results matrix
- [`docs/splunk-detection-logic.md`](docs/splunk-detection-logic.md) — every SPL query explained
- [`docs/mitre-mapping.md`](docs/mitre-mapping.md) — technique mapping per scenario, tool-tagged vs. analyst-assigned
- [`docs/troubleshooting.md`](docs/troubleshooting.md) — every real infrastructure problem hit and how it was fixed
- [`docs/demo-workflow.md`](docs/demo-workflow.md) — interview walkthrough script
- [`docs/PROJECT-REVIEW.md`](docs/PROJECT-REVIEW.md) — self-review: strengths, problems found, changes made, remaining gaps, rating
- [`docs/release-checklist.md`](docs/release-checklist.md) — pre-publication checklist, including the open rule 100200 retest
- [`docs/repository-audit.md`](docs/repository-audit.md) — what was checked when the graphics were integrated, and what was found
- [`LIMITATIONS.md`](LIMITATIONS.md) — what this lab is, and isn't

## Repository Layout

```
README.md                     this file
LICENSE                       MIT license
LIMITATIONS.md                scope and honest gaps
detections/splunk/            4 SPL files (saved searches, ad-hoc search, dashboard panels)
detections/wazuh/             local_rules.xml, integration block, integration script (+ original PDFs)
scenarios/                    SOC-001 to SOC-005 write-ups
incidents/                    INC-001, INC-002 incident reports
evidence/                     real screenshots and REPRODUCE.md per scenario
docs/                         architecture, comparison, MITRE mapping, troubleshooting, visual overview
docs/images/                  Graphviz architecture diagrams + 3 conceptual illustrations (not evidence)
scripts/validate_repo.py      link, image, XML and structure checks
```



## License

Released under the [MIT License](LICENSE).
