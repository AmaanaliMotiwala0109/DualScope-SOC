# Project Review

A self-review of this project across two passes, written the way an
independent reviewer's notes would read — what was already strong, what
was wrong or weak, what was changed, what still needs the project owner's
own hands (since both passes were done without access to the live VMs),
and a final rating. Pass 2 (most recent) builds on Pass 1 without
rebuilding anything already fixed.

## Original Project Strengths (identified in Pass 1, still true)

- **Real, evidenced troubleshooting history.** `docs/troubleshooting.md`
  (16 entries) is unusually honest for a portfolio project — firewall
  misconfigurations, permission issues, installer typos, shell-quoting
  corruption, and a genuine credential-exposure incident were all kept
  rather than cleaned out of the final narrative.
- **Real detection bugs found and fixed, not just noted**: rule 100100's
  missing file-creation coverage, and rule 100200's re-fire scaling issue,
  both fixed in `detections/wazuh/local_rules.xml` with before/after
  context preserved in comments.
- **Evidence organization.** Every scenario has its own `evidence/` folder
  with real screenshots (41 total, verified as actual PNG files, not
  placeholders) and a `REPRODUCE.md`.
- **Honest scope discipline.** The project distinguishes tool-tagged from
  analyst-assigned MITRE mappings, flags the `bruteuser`/`bruteuser2`
  discrepancy instead of quietly fixing it, and documents the WinRM
  scenario as deliberately parked rather than abandoned without
  explanation.

## Pass 1 — Problems Identified and Fixed

1. **XML comment syntax error.** `local_rules.xml` contained comment
   separator lines made entirely of hyphens, illegal inside an XML
   comment per spec. Confirmed with `xmllint`. **Fixed.**
2. **Scenario docs lacked a single consistent structure.** **Fixed** — all
   5 scenarios restructured to a 12-point format (objective, attack
   simulation, MITRE mapping, telemetry, per-platform detection logic,
   results, evidence, investigation, false positives, response,
   limitations).
3. **No architecture image**, only an ASCII diagram. **Fixed** — generated
   a detailed Graphviz diagram (PNG + SVG).
4. **INC-002 had a stretched MITRE mapping** (T1588.006) applied to a
   passive vulnerability scan. **Fixed** — mapping removed, reasoning
   documented in both the incident and `docs/mitre-mapping.md`.
5. **Incident reports used a lighter structure.** **Fixed** — rewritten to
   a 15-field professional IR format, with actions-performed explicitly
   separated from recommendations.
6. **No beginner-friendly SPL walkthrough.** **Fixed** — added
   `docs/splunk-detection-logic.md`.
7. **No formal results matrix.** **Fixed** — added `docs/comparison.md`.
8. **README lacked several required sections.** **Fixed** — rewritten to
   15 sections.
9. **No demo/interview script.** **Fixed** — added `docs/demo-workflow.md`.
10. **Rule 100200's fix risked being presented as proven** from a single
    historical pre-fix test run. **Fixed** — explicit "configured, not yet
    re-validated live" language added everywhere it's discussed.

## Pass 2 — Problems Identified and Fixed (this review)

1. **SOC-005 conflated a manual finding with an automated detection.**
   The scenario (and the README/`docs/comparison.md` results matrix)
   described both platforms as "Validated" for the weak-password finding,
   via the shared SOC-003 pipeline. On review, that overstated what
   actually happens: the *brute-force attempt* is genuinely detected by
   both platforms' existing rules, but **no rule on either platform
   specifically distinguishes a successful credential guess from the
   surrounding failed attempts** — that fact was established by a human
   reading Hydra's output and cross-referencing the raw log, not by an
   automated alert. **Fixed** — `scenarios/SOC-005-weak-password-rockyou.md`
   section 7 now splits this into two explicit rows (the underlying
   credential finding: **Manually validated**; a dedicated automated
   successful-guess detection: **Not implemented**), and `README.md` /
   `docs/comparison.md` were updated to match, including defining
   "Manually validated" as a distinct label from "Validated" so a human
   finding is never presented as a SIEM-caught detection.
2. **SOC-002's MITRE mapping (T1565.001) was not well-supported.** The
   activity that triggers this scenario's FIM alerts is the lab operator's
   own controlled create/modify/delete test file operations, used to
   validate that FIM works — not observed adversary data manipulation.
   Tagging it with an Impact-tactic technique conflated routine validation
   testing with attacker behavior. **Fixed** — the mapping was removed
   from the scenario doc, from `docs/mitre-mapping.md`, from the README's
   scenario table, and from custom rule 100100's `<mitre>` block in
   `local_rules.xml` (confirmed the rule and file still validate cleanly
   with `xmllint` after the change). Each location now explains that FIM
   is a defensive monitoring capability — detecting that a file changed
   does not, by itself, establish malicious intent.
3. **"Webhook" terminology implied external delivery that doesn't
   exist.** The integration script is named `custom-brute-webhook` and
   many places described its output as a "webhook notification" or
   "webhook pipeline" — language that reads as if alerts were being sent
   to an external HTTP endpoint, Slack, Teams, or a SOAR platform. In
   reality, the script only appends matching alert JSON to a local file
   (`/var/log/soc_lab_notifications.log`) on WAZUH-SERVER; it makes no
   outbound network call. **Fixed** — the script's filename was kept
   as-is (it's the real deployed artifact, and renaming it would be an
   unnecessary rebuild of working infrastructure), but every description
   of its *behavior* was corrected to "local notification-log
   integration" / "appends to a local log file," with an explicit
   terminology note added to `detections/wazuh/README.md`. Updated:
   `README.md`, `docs/architecture.md`, `docs/comparison.md`,
   `docs/demo-workflow.md`, `docs/troubleshooting.md`, `LIMITATIONS.md`,
   `scenarios/SOC-003-ssh-bruteforce.md`, and the architecture diagram's
   node label in `docs/images/dualscope-architecture.dot` (the detailed
   PNG/SVG were re-rendered after this change).
4. **No simplified architecture image for the README.** The existing
   detailed diagram (kept unchanged, still linked from `docs/architecture.md`
   and the README) is dense — appropriate for deep technical review, less
   so as the first thing a reader sees. **Fixed** — added a second,
   simpler diagram, `docs/images/dualscope-architecture-simple.png`
   (16:9, Graphviz, dark theme), showing only the five documented hosts,
   the two telemetry pipelines, and the attack-traffic arrow, with the
   same real network segments (`192.168.56.0/24`, `192.168.100.0/24`) and
   no invented components or connections. README section 3 now shows this
   simplified image first and links to the detailed one for full depth.

## Changes Made (Pass 2 summary)

- Reclassified SOC-005 in its scenario doc, `README.md`, and
  `docs/comparison.md` to separate a manually-validated credential finding
  from a not-implemented automated successful-guess detection.
- Removed the T1565.001 MITRE mapping from SOC-002 (scenario doc, custom
  rule 100100's XML, `docs/mitre-mapping.md`, README) and explained why.
- Corrected "webhook" terminology across 9 files to accurately describe a
  local notification-log integration, without removing or renaming the
  underlying script.
- Re-rendered the detailed architecture diagram after its one label change,
  and added a new simplified 16:9 diagram for the README.
- Re-ran full validation: XML syntax (both Wazuh config files, still
  valid), internal Markdown links and evidence-file references (all
  resolve), and cross-checked SOC-002/SOC-005/INC-002 MITRE-mapping
  consistency between `docs/mitre-mapping.md` and the scenario/incident
  docs that reference them.
- Did not re-introduce any claim that rule 100200's suppression fix has
  been validated against a live repeat attack — that remains marked
  pending in every location it's discussed.
- No existing evidence, screenshots, troubleshooting history, working
  SPL, or Wazuh rule *logic* was altered beyond the documented MITRE-tag
  removal (a `<mitre>` block deletion, not a detection-logic change — the
  rule still matches the same events it did before).

## Changes That Still Require Manual Validation

Unchanged from Pass 1, plus nothing new was introduced in Pass 2 that
needs live verification (the Pass 2 changes were documentation/
terminology/MITRE-mapping corrections and a new diagram, not new
functional claims):

1. **Re-run a live repeat SSH brute-force attack against UBUNTU-AGENT**
   and confirm rule 100200 now fires exactly once (not 5-7 times) per
   attack, with exactly one new entry in the local notification log. This
   remains the single most important open validation step, and is still
   explicitly marked as pending (not proven) everywhere it's discussed.
2. **Confirm both architecture images render correctly on GitHub** (font
   availability, color contrast in GitHub's light/dark themes) — both were
   rendered and visually reviewed in this session at full and thumbnail
   size, but neither was checked against GitHub's actual rendering
   pipeline.
3. **Re-verify the `bruteuser`/`bruteuser2` log discrepancy** noted in
   SOC-003 — this review did not have the raw log access needed to
   resolve it, only to continue flagging it accurately.
4. Spot-check that evidence file paths referenced in each scenario still
   match what's on disk after any future edits to the `evidence/` folders.

## Remaining Limitations

Unchanged from `LIMITATIONS.md`: single-analyst lab (no blind validation
or independent red team), throttled/non-realistic attack timing for VM
stability, no SOAR/ticketing integration or external webhook delivery
(documented decision, not an oversight — and now accurately described as
such throughout), the WinRM/Windows brute-force scenario parked
mid-project, the 300-second Wazuh suppression window is a judgment call
rather than a tuned production value, no automated rule distinguishes a
successful credential guess from a failed one (SOC-005), and no
resource-consumption benchmarking beyond the one observed swapfile
requirement.

## Final Project Rating

**9.5/10.**

Rationale: Pass 1 brought the project from "strong lab work, inconsistent
write-up" to a well-structured, evidence-backed portfolio piece. Pass 2
closed three remaining accuracy gaps that a sharp technical interviewer
would likely have caught: an automated-vs-manual detection conflated in
SOC-005, a stretched MITRE mapping on routine FIM test activity in
SOC-002, and terminology ("webhook") that implied integration capability
the project doesn't actually have. None of these were fabrications — they
were optimistic framing that this pass corrected to exactly match what
was built and tested. The project now also has both a quick-read and a
deep-dive architecture view. The remaining half-point is withheld for the
same reason as before: the single most consequential unverified claim in
the project — that the rule 100200 suppression fix actually produces one
alert per attack under live conditions — still hasn't been re-tested
against the real lab, and that test is outside what this review could
perform without VM access. Once that live re-test is run and documented,
this project has no known remaining accuracy gaps that this review could
identify.
