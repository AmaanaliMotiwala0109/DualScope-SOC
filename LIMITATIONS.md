# Limitations and Scope

This is a home lab built to practice and demonstrate detection engineering
skill, not a production SOC deployment. Being upfront about what it is and
isn't is part of the project's documentation discipline — the goal is
honest evidence of real skill, not an inflated claim of production
experience.

## Lab scale and resources

- WAZUH-SERVER and UBUNTU-AGENT run as 2 vCPU / 3.7 GB VMs. WAZUH-SERVER
  needed a 2 GB swapfile to avoid soft lockups while running manager +
  indexer + dashboard together under load (see `docs/troubleshooting.md`).
- Attack traffic (Hydra runs) was deliberately throttled (`-t 1 -W 2`) and
  checked against `uptime`/`free -h` before and during longer runs, rather
  than run at realistic attacker speed, to avoid destabilizing the VMs.
  This means brute-force timing in this lab is slower than a real attack
  would be — the detection logic is still valid, but the volume/speed
  profile is not representative of a real incident.
- This is a single-analyst lab: one person built the attacks, the
  detections, and the write-ups. There was no blind validation by a
  separate analyst, and no adversarial red team independent of the person
  documenting the blue-team side.

## What's not here

- **No SOAR/ticketing integration, and no external webhook delivery.**
  The Wazuh integration script (named `custom-brute-webhook`, but not
  itself a webhook — it does not make any outbound network call) writes
  matching alerts to a local log file only, not a real notification
  channel (Slack/Teams/email/SOAR). This was an explicit, documented
  decision: the only email account available for testing wasn't suitable
  for real SMTP/app-password setup, so a local log file was built instead
  of faking email delivery. See `detections/wazuh/README.md` for the
  reasoning and exact terminology.
- **No Windows brute-force scenario.** A WinRM/evil-winrm brute-force
  attempt against WIN-VM was scoped out partway through — the WinRM
  "Public vs. Private network profile" firewall issue was found and fixed
  (documented in `docs/troubleshooting.md`), but the brute-force scenario
  itself was parked rather than finished.
- **Rule 100200's suppression window (`ignore="300"`) is a judgment call**
  for this lab's traffic patterns, not a value tuned against real baseline
  data. A production deployment would tune this against actual attack
  duration distributions and alert-fatigue tolerance, not a single lab's
  observed runs.
- **MITRE ATT&CK mapping is mixed tool-tagged and analyst-assigned.** Where
  a technique ID comes directly from the tool's own alert data, it's marked
  tool-tagged; where it was added by hand while writing up a scenario, it's
  marked analyst-assigned. See `docs/mitre-mapping.md` — this distinction
  is kept explicit rather than presenting every mapping as if the tool
  reported it natively.

## One open item, not silently resolved

During the SOC-003 Dec 4 repeat test, one early local notification-log
entry appeared to reference `bruteuser` rather than `bruteuser2` (the account actually
used in that run). The scenario write-ups and evidence use `bruteuser2`
throughout as the verified account; the stray reference was not deleted
from the raw log, but it's flagged here rather than quietly edited away.

## What this project does demonstrate

- Standing up and cross-wiring two SIEM/XDR stacks against the same
  endpoints, including real infrastructure troubleshooting (firewall rules,
  log-reader permissions, installer typos, shell quoting corruption,
  resource-constrained VM stability).
- Writing, testing, and fixing custom correlation rules based on evidence
  (not assumption) of what the rules actually did and didn't catch.
- Building scheduled alerts and a dashboard in Splunk, and a custom
  integration script in Wazuh that appends matching alerts to a local
  notification log (not an external webhook, despite its filename).
- Mapping detections to MITRE ATT&CK with an explicit line between what the
  tool reported and what the analyst assigned.
- Documenting real findings end-to-end as scenario write-ups and incident
  tickets, the way an L1 analyst would hand off work for review.
