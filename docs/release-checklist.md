# Release Checklist

Work through this before making the repository public or tagging a
release. Items marked **OPEN** are not done and are not claimed as done.

## Automated checks

- [ ] `python3 scripts/validate_repo.py` exits 0 (Markdown links and
      anchors, image paths, referenced evidence files, XML well-formedness,
      rule parameters, pending-status language).
- [ ] `xmllint --noout detections/wazuh/ossec.conf.integration-block.xml`
      passes. For `local_rules.xml`, which has several top-level groups,
      validate through a wrapper:
      `(echo '<root>'; cat detections/wazuh/local_rules.xml; echo '</root>') | xmllint --noout -`
- [ ] Confirm the two `.xml` files still match the live files on
      WAZUH-SERVER (they were transcribed from the PDF copies):
      `diff detections/wazuh/local_rules.xml /var/ossec/etc/rules/local_rules.xml`

## Rule 100200 live retest

**OPEN.** This is the one claim the project cannot yet make. Until it is
done, every document must keep describing the `ignore="300"` fix as
*configured and restart-confirmed, not yet re-tested live*.

1. Confirm the deployed rule has `ignore="300"`:
   `grep -A2 'id="100200"' /var/ossec/etc/rules/local_rules.xml` and that
   `systemctl status wazuh-manager` is clean.
2. Record the baseline on WAZUH-SERVER:
   `grep -c '"id":"100200"' /var/ossec/logs/alerts/alerts.json` and
   `grep -c . /var/log/soc_lab_notifications.log`. Note the time.
3. Check `uptime; free -h` on UBUNTU-AGENT, then from Kali run the
   throttled attack once:
   `hydra -l bruteuser2 -P /usr/share/wordlists/rockyou.txt -t 1 -W 2 ssh://192.168.56.20`
   (make sure `bruteuser2` exists; do not leave a similarly named account
   behind, see the `bruteuser` discrepancy in `LIMITATIONS.md`).
4. Re-run the two counts from step 2 and list the new alerts with
   timestamps and source IP. Keep the attack inside one suppression window
   if you want to test single-fire behaviour; if it runs longer than 300 s
   a second alert is expected by design and should be reported as such.
5. Capture screenshots and raw output into
   `evidence/SOC-003-ssh-bruteforce/` under new, dated filenames. Do not
   overwrite existing evidence.
6. **Only if the result supports it**, update status wording in
   `README.md`, `detections/wazuh/README.md`,
   `scenarios/SOC-003-ssh-bruteforce.md`, `docs/comparison.md`,
   `docs/PROJECT-REVIEW.md` and `docs/release-checklist.md`. If the rule
   still re-fires, record that result and fix the rule instead.

## Content accuracy

- [ ] Every "Validated" label has a screenshot or raw log in `evidence/`.
- [ ] No document claims external webhook, Slack, Teams, email or SOAR
      delivery. The integration appends to a local file.
- [ ] No accuracy, precision, recall, false-positive or latency numbers
      were added.
- [ ] The three conceptual graphics are described as illustrations
      everywhere they appear, and none is cited as proof of a result.
- [ ] Decide whether to crop the generator watermark (small star, lower
      right) from the three graphics, or edit the graphics so they match the
      lab (see "Where the graphics simplify or differ" in
      [`visual-overview.md`](visual-overview.md)).

## Privacy and safety review (manual)

- [x] Evidence screenshots reviewed (visually and by OCR); real name and machine SIDs redacted in two images. Re-run this check if you add screenshots.
- [ ] (original item) Open every file in `evidence/` and check for credentials, tokens,
      API keys, internal addresses beyond the lab ranges, and personal data.
      `docs/troubleshooting.md` entry 14 records a real exposed Splunk seed
      password that was rotated; confirm it appears in no screenshot or
      raw log.
- [ ] `scenarios/SOC-001-local-account-creation.md` names the lab operator
      and the Windows host name. Decide whether that should be public.
- [ ] Test-account credentials (`bruteuser2` / `qwerty`) belong to a lab
      account only; confirm nothing reused elsewhere.
- [ ] Hostnames in the SPL files (`DESKTOP-L3EG03R`, `ubuntuwazuhagents`)
      are the lab's own; keep or genericise deliberately.
- [ ] `.gitignore` reviewed; `git status` shows no unexpected files
      (raw logs, VM images, wordlists, key files).

## Repository presentation

- [x] `LICENSE` added (MIT, "DualScope SOC authors"). Change the license or the copyright holder if you prefer.
- [ ] Set the GitHub description, for example "Splunk Enterprise vs. Wazuh
      comparative detection lab with evidence-backed SOC investigations",
      and topics such as `soc`, `siem`, `splunk`, `wazuh`, `detection-engineering`,
      `mitre-attack`, `blue-team`.
- [ ] Preview `README.md` on GitHub in light and dark themes: the images are
      about 3 MB each and have not been checked against GitHub's renderer
      (**OPEN**).
- [ ] Consider whether `docs/PROJECT-REVIEW.md` (a self-assigned rating)
      should stay as is for a public audience.
- [ ] Optional: tag `v1.0.0` only after the rule 100200 retest is resolved, or tag it
      and keep the open item visible in the release notes.

## Known evidence notes

Recorded in [`repository-audit.md`](repository-audit.md): a screenshot whose
filename does not match its content, the PDF-only Wazuh configuration in
the supplied archive, and the graphics-versus-lab differences.
