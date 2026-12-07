# Repository Audit: graphics integration

Record of what was checked, changed and found when the four presentation
graphics were added. Written to be factual: it lists what was verified, and
separately what could not be.

## Changes made

| Change | Files |
|---|---|
| Four conceptual graphics added (resized to 2200 px wide, about 3 MB each; no content altered). Three were later replaced by corrected versions. | `dualscope-platform-overview.png`, `dualscope-siem-workflow-architecture.png`, `dualscope-soc-investigation-lifecycle.png` |
| Visual overview page with captions, evidence-vs-illustration table, and graphic/lab differences | `docs/visual-overview.md` |
| README: evidence-policy note, Visual Overview, Attack Simulation, Detection Results, expanded Installation and Reproduction, repository layout, index entries. Sections renumbered; every original paragraph retained. | `README.md` |
| Wazuh XML files created from the supplied PDFs (see below) | `detections/wazuh/local_rules.xml`, `detections/wazuh/ossec.conf.integration-block.xml` |
| Wazuh README: provenance note, PDFs listed, backup step added to install | `detections/wazuh/README.md` |
| Demo script: corrected a reference to a section that does not exist in SOC-003; optional conceptual opener added | `docs/demo-workflow.md` |
| Public-release files | `.gitignore`, `docs/release-checklist.md`, `scripts/validate_repo.py`, this file |

## Preservation

Compared by SHA-256 against the archive as supplied (76 files): **0 files
removed, 3 modified** (`README.md`, `docs/demo-workflow.md`,
`detections/wazuh/README.md`), all other files byte-identical. This covers
every SPL file, scenario, incident report, MITRE mapping, troubleshooting
record, `LIMITATIONS.md`, `docs/comparison.md`, `docs/PROJECT-REVIEW.md`,
all `REPRODUCE.md` files, the original Graphviz diagrams, the Wazuh PDFs
and the integration script, and every evidence screenshot.

## Findings

1. **The Wazuh configuration was supplied only as PDFs.** The archive held
   `local_rules.pdf` and `ossec.conf.integration-block.pdf`, but the
   README, install steps, scenarios and `PROJECT-REVIEW.md` all refer to
   `local_rules.xml` and `ossec.conf.integration-block.xml`, so those
   references were broken and the install commands could not run.
   The XML was transcribed from the PDFs. Whitespace-normalised, it equals
   the PDF text exactly, and the one regex that the PDF layout had split
   across two lines (rule 100300) was checked against the rule screenshot.
   `PROJECT-REVIEW.md` says the original XML carried explanatory comments;
   the PDF has none, so the transcription has only a provenance header.
   **Not verified:** that the transcription equals the live file on
   WAZUH-SERVER. Diff before use.
2. **XML validity.** Both files parse (the rules file inside a temporary
   root, since Wazuh rule files have several top-level groups and are not a
   single-root document). The earlier `xmllint` claims in the docs refer to
   files that were not in the archive, so they could not be re-checked.
3. **One screenshot filename did not match its content (corrected).**
   the SOC-003 screenshot formerly named wazuh_custom-rule-100200_xml_v2 (now `wazuh_notification-log_tail_2026-12-02.png`)
   is listed in SOC-003 section 8 as the post-fix rule XML. The image shows
   `tail -n 5 /var/log/soc_lab_notifications.log` with one entry dated
   2026-12-02 and empty fields. It does not show `ignore="300"`. The
   pre-fix XML screenshot is correct. Consequently **no screenshot in
   `evidence/` shows the post-fix rule or a clean manager restart**; the
   post-fix state rests on the PDF rule copy and the project's own
   statement. The screenshot was left untouched. Consider renaming it and
   correcting the SOC-003 table.
4. **Graphics revision.** The first set of graphics differed from the lab
   (who launches each simulation, which agents run where, FIM, the dashboard's
   role). Three were regenerated and checked at full resolution: the platform
   overview, the workflow architecture and the investigation lifecycle now
   match the documents. **The technical architecture graphic was not
   replaced.** The regenerated version still has two faults: the operator
   test arrow points only at UBUNTU-AGENT although account creation and
   PowerShell ran on WIN-VM, and the connector lines run from the Windows
   forwarders into the Ubuntu agent boxes, which reads as Windows feeding
   Ubuntu. The earlier version stays in the repo, with its differences
   listed in [`visual-overview.md`](visual-overview.md).
   A second regenerated version fixed the operator-test arrows but still
   draws the Kali arrow onto WIN-VM (Kali only attacked UBUNTU-AGENT), ends the
   Ubuntu Splunk forwarder's line beside the Wazuh agents, and ends the
   Windows Splunk line over the SPL searches box instead of the Universal
   Forwarders. It was not adopted.
   **Graphviz diagrams re-checked and redrawn (rev 2).** Faults found in
   `dualscope-architecture.dot`: the Kali edge ended at the Wazuh agent instead
   of the Ubuntu `auth.log`; Windows Security events did not feed the Wazuh
   agent although rule 60109 (SOC-001) depends on them; Windows FIM
   (`C:\soclab_fim`, SOC-002) was missing; the Wazuh dashboard was drawn on
   the HOST although it runs on WAZUH-SERVER and the HOST only browses to it;
   the operator-run tests were not shown; rule 100200 had no "retest pending"
   note; and the 4824 px width made text unreadable when embedded. The simple
   diagram lacked Windows FIM and the operator tests and had an unbalanced
   layout. Both `.dot` sources were corrected and the PNG and SVG files
   re-rendered; the previous sources are replaced, not kept.
5. **The conceptual graphics carry a generator watermark** and contain
   decorative mini-charts, some with garbled text.
6. **Several evidence filenames said "webhook" (renamed in the later pass; the next paragraph describes the old names)** (for example
   the former webhook_notifications-log_raw-json_7-matches file, now `wazuh_notification-log_raw-json_7-matches.png`). The scenario already
   notes that these names predate the terminology correction; the content
   is the local notification log.

## Automated results

`python3 scripts/validate_repo.py` checks Markdown links and anchors, image
paths, backticked file paths, screenshot names, XML parsing, the rule 100100
/ 100200 parameters, that all four graphics are linked from the README, and
that pending-retest language for rule 100200 is still present.

## Not verified

- Rendering on GitHub (light and dark themes, image load time).
- That any screenshot is free of sensitive data (manual review is on the
  [release checklist](release-checklist.md)).
- Anything that needs the lab itself: the rule 100200 live retest, the live
  rule files, product versions, the `bruteuser` log discrepancy.

## Update: pre-publication pass

- Evidence screenshots reviewed (visual + OCR). Redacted a real personal name and machine SIDs in `evidence/INC-001-local-account-creation/wazuh_rule-60109.png` and a user-profile path in `evidence/setup/splunk_dashboard_linux-sudo-commands-panel.png`. The name was also replaced in `INC-001` and `SOC-001`.
- The faulty technical-architecture illustration (technical-architecture graphic) was retired and deleted; the Graphviz diagrams are the topology reference.
- MIT `LICENSE` added.

- Renamed four SOC-003 screenshots whose names did not match their content (the former xml_v2 file is a notification-log `tail`, not post-fix XML; the former webhook-log_early-test file is a Wazuh Discover search; the two "webhook" files now say notification log / integration script). SOC-003 section 8 now states that **no post-fix rule screenshot exists**, and the "Webhook notification" result row is now "Local notification-log integration".
