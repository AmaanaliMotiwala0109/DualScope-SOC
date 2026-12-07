# Visual Overview

This page collects the project's three presentation graphics, explains what
each one shows, and states plainly how far each one can be relied on.

## How to read the images in this repository

The repository contains three different kinds of image. They are not
interchangeable, and only the third kind is proof that something happened.

| Kind | Where | What it is | Counts as evidence? |
|---|---|---|---|
| **Conceptual illustrations** | `dualscope-platform-overview.png`, `dualscope-siem-workflow-architecture.png`, `dualscope-soc-investigation-lifecycle.png` | Presentation graphics produced with an AI image tool (the files carry the generator's watermark). They summarise the design and workflow. Icons, mini-charts and thumbnails inside them are decorative. | **No** |
| **Generated architecture diagrams** | `docs/images/dualscope-architecture.png` / `.svg` / `.dot`, `dualscope-architecture-simple.png` / `.svg` / `.dot` | Graphviz diagrams rendered from the `.dot` sources in the repository, drawn from the documented hosts, networks and flows (revision 2, re-checked against [`architecture.md`](architecture.md) and the scenario write-ups). | No. They describe the design; they are not captured output. |
| **Evidence screenshots** | `evidence/**/*.png` | Screenshots taken from the actual Splunk Enterprise, Wazuh and terminal sessions during testing. | **Yes**, within the limits stated in each scenario document |

> **Rule used throughout this repository:** a detection is described as
> validated only when an evidence screenshot or raw log in `evidence/`
> supports it, and the status is taken from
> [`comparison.md`](comparison.md), not from any graphic on this page. None
> of the three graphics below contains a Splunk or Wazuh screenshot, test
> result, or alert.

---

## 1. Platform overview

![DualScope SOC platform overview: Splunk capabilities on the left, comparison and investigation in the centre, Wazuh capabilities on the right](images/dualscope-platform-overview.png)

**Caption.** *Capability map of the platform: Splunk Enterprise log analytics
and detections, Wazuh endpoint monitoring and rules, and the shared
comparison and investigation work between them.*

**Description.** The left column lists the Splunk-side work (centralized log
analytics, SPL detection searches, Windows event investigation, scheduled
alerts). The right column lists the Wazuh-side work (endpoint monitoring,
built-in and custom XML rules, file integrity monitoring, marked
"Wazuh only", and security alert investigation). The centre column lists
the work that joins them: detection comparison, alert validation, evidence
analysis, incident investigation and MITRE ATT&CK mapping, applied only when
evidence supports it. The footer reads "5 scenarios, 2 platforms, same
endpoints".

**Use it for:** explaining scope at a glance. The icons are illustrative
only. Where each capability was actually exercised, and with what result,
is recorded in [`comparison.md`](comparison.md).

## 2. End-to-end SIEM workflow architecture

![DualScope SOC end-to-end detection workflow in five sections: test activity, endpoints, two independent pipelines, detection comparison, SOC investigation](images/dualscope-siem-workflow-architecture.png)

**Caption.** *Left-to-right flow from test activity through the endpoints and
two independent pipelines to detection comparison and SOC investigation.*

**Description.** Section 1 separates the Kali SSH brute force (Hydra) from
the on-endpoint tests (account creation, encoded PowerShell, FIM test
files). Section 2 shows the Windows 10 VM (Event Logs, Sysmon) and the
Ubuntu VM (`auth.log`, auditd, FIM), with a Splunk Universal Forwarder and a
Wazuh Agent on each. Section 3 shows the Splunk pipeline (Universal
Forwarder, Splunk Enterprise, SPL searches, scheduled alerts) and the Wazuh
pipeline (agent, manager with built-in and custom XML rules, indexer,
dashboard) as independent lanes. Sections 4 and 5 show alert review and
validation feeding the analyst's investigation, event timeline, MITRE
mapping, evidence documentation and limitations review.

**Use it for:** explaining how an event travels from endpoint to analyst.

## 3. SOC incident investigation lifecycle

![SOC incident investigation lifecycle in six stages: test activity, log collection, detection, alert validation, investigation, documentation](images/dualscope-soc-investigation-lifecycle.png)

**Caption.** *Six-stage investigation lifecycle used across the scenarios and
incident reports.*

**Description.** Stage 1 is the test activity (Hydra SSH brute force from
Kali, operator-run account creation, encoded PowerShell, FIM test files).
Stage 2 collects Windows Event Logs, Sysmon, Linux `auth.log` and FIM
events. Stage 3 applies Splunk SPL searches and scheduled alerts and Wazuh
built-in and custom XML rules. Stage 4 reviews alerts, checks timestamps,
separates true from false positives and verifies against original logs.
Stage 5 identifies source IP and endpoint, examines user and process
activity, builds a timeline, applies MITRE ATT&CK only when evidence
supports it, and compares Splunk and Wazuh. Stage 6 records results,
preserves evidence and documents limitations and open items. The footer
repeats the open item: the Wazuh rule 100200 suppression fix is awaiting a
live retest.

**Use it for:** framing how the scenario write-ups in
[`../scenarios/`](../scenarios/) and incident reports in
[`../incidents/`](../incidents/) are structured. The real,
evidence-backed examples are [INC-001](../incidents/INC-001-local-account-creation.md)
and [INC-002](../incidents/INC-002-vulnerability-scan-burst.md).

---

## Where the graphics simplify or differ from the documented lab

The three graphics above were revised to match the scenario documents and
[`architecture.md`](architecture.md). The earlier "technical architecture" graphic was **retired** because it drew Kali attacking Windows and fed Splunk into the Wazuh pipeline; use the Graphviz diagrams for topology. When there is a
conflict, the scenario documents and evidence folders are authoritative.

| Topic | Graphic | What it shows | What the repository documents |
|---|---|---|---|
| On-endpoint tests in the diagram | 2 to 4 | Test activity drawn as one stage feeding the endpoints. | Correct in substance. The diagram does not say which endpoint each test ran on; see the table in the README's Attack Simulation section. |
| Watermark | 1 to 4 | A small star mark in the lower-right corner. | It is the image generator's mark and does not belong to the project. Crop it before publication if preferred. |
| Detection status | all | Only the lifecycle graphic mentions status (the open rule 100200 item). | Statuses live in [`comparison.md`](comparison.md). The rule 100200 `ignore="300"` fix is **configured but not yet re-tested against a fresh live attack**. |

## Real Splunk and Wazuh screenshots

The only screenshots of the actual tools are under [`../evidence/`](../evidence/):

| Folder | Contents |
|---|---|
| [`evidence/setup/`](../evidence/setup/) | Splunk dashboard panels and a Linux sudo-log query |
| [`evidence/INC-001-local-account-creation/`](../evidence/INC-001-local-account-creation/) | Splunk EventCode 4720 search; Wazuh rule 60109 |
| [`evidence/SOC-002-file-integrity-monitoring/`](../evidence/SOC-002-file-integrity-monitoring/) | Wazuh FIM events, rules 100100 / 554, terminal output |
| [`evidence/SOC-003-ssh-bruteforce/`](../evidence/SOC-003-ssh-bruteforce/) | Hydra runs, Splunk alert history and SPL, Wazuh rule 100200 hits, local notification log |
| [`evidence/SOC-004-encoded-powershell/`](../evidence/SOC-004-encoded-powershell/) | Splunk Sysmon searches, Wazuh rule 100300 hit, auditd hits |
| [`evidence/SOC-005-weak-password/`](../evidence/SOC-005-weak-password/) | Hydra output showing the found credential |
| [`evidence/INC-002-vuln-scan/`](../evidence/INC-002-vuln-scan/) | Wazuh Vulnerability Detection dashboard |

Each folder has its own `REPRODUCE.md`.
