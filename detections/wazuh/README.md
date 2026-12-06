# Wazuh detections

**Terminology note:** the integration script below is named
`custom-brute-webhook` (its filename, kept as-is since it's the actual
deployed artifact), but it is **not a webhook** in the networking sense —
it does not send an HTTP request to any external endpoint, and it does not
deliver to Slack, Teams, email, or a SOAR platform. It is a local Wazuh
integration script that **appends the matching alert's raw JSON to a
local log file** on WAZUH-SERVER. The rest of this document and the rest
of the project refer to this as the "local notification-log integration"
or "local notification log" rather than "webhook" to avoid implying
external delivery that does not exist.

| File | Purpose |
|---|---|
| `local_rules.xml` | Custom correlation rules 100100 (Linux FIM), 100200 (SSH brute-force aggregation), 100300 (encoded PowerShell from cmd.exe) |
| `custom-brute-webhook` | Integration script (filename only; not a real webhook — see note above) that appends the full raw alert JSON for rule 100200 hits to `/var/log/soc_lab_notifications.log` |
| `ossec.conf.integration-block.xml` | The `<integration>` block that wires rule 100200 to the integration script |
| `local_rules.pdf`, `ossec.conf.integration-block.pdf` | The original PDF copies of the two XML files as supplied. Retained unchanged. |

**Provenance of the XML files.** The two `.xml` files were transcribed from
the PDF copies; whitespace-normalised, their content matches the PDFs
exactly, and the 100300 regex was cross-checked against
`evidence/SOC-004-encoded-powershell/wazuh_custom-rule-100300_xml.png`.
Diff them against the live files on WAZUH-SERVER before relying on them.
`local_rules.xml` holds several top-level `<group>` elements (normal for
Wazuh) so it is not a standalone XML document; `scripts/validate_repo.py`
wraps it in a temporary root before parsing.

## Install

```bash
# as root on WAZUH-SERVER
# back up first: this replaces any rules already in local_rules.xml
cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak
cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak
cp local_rules.xml /var/ossec/etc/rules/local_rules.xml
cp custom-brute-webhook /var/ossec/integrations/custom-brute-webhook
chown root:wazuh /var/ossec/integrations/custom-brute-webhook
chmod 750 /var/ossec/integrations/custom-brute-webhook

# paste the contents of ossec.conf.integration-block.xml inside
# <ossec_config> ... </ossec_config> in /var/ossec/etc/ossec.conf

systemctl restart wazuh-manager
systemctl status wazuh-manager   # confirm clean restart, no config errors
```

## Rule 100200 suppression — validation status

The `ignore="300"` fix on rule 100200 has been verified by:
- XML inspection of the deployed rule (`frequency="5" timeframe="120"
  ignore="300"` present and syntactically correct — confirmed with
  `xmllint`).
- A clean `wazuh-manager` restart with no configuration errors after the
  change.

**It has not yet been re-validated against a fresh, live repeat brute-force
attack** to directly confirm it now produces exactly one alert and one
local notification-log entry per sustained attack instead of the original
5-7. That
re-test is a documented pending step (see `scenarios/SOC-003-ssh-
bruteforce.md`, section 12), not something this project claims as proven
from a single historical test run. Treat the fix as "correctly configured,
not yet re-tested live" rather than "production-validated."

## Known limitations (still open)

- Rule 100100's `^/opt/soclab_fim/` path match is Linux-only; the Windows
  side relies on Wazuh's built-in FIM rules (550/553/554) directly rather
  than a matching custom rule, since the lab's Windows FIM scope was
  validation-only (see `evidence/SOC-002-file-integrity-monitoring/`).
- Rule 100200's `ignore="300"` suppression window is a judgment call for
  this lab's traffic patterns, not a tuned production value — in a real
  SOC this would be tuned against baseline attack durations and alert
  fatigue tolerance. This single lab's observed re-fire counts (2x, then
  5-7x on a longer run) are not a statistically robust basis for a
  production suppression value; they only motivated the fix.
- The `custom-brute-webhook` script writes to a local log file only —
  despite its filename, it does not send to any external destination. A
  production version would POST to a real webhook endpoint or SOAR intake
  (Slack, Teams, etc.) instead of appending to a local file — this lab
  used a local file because the only email account available for testing
  was not suitable for real SMTP/app-password configuration (a documented
  decision, not an oversight, and not a claim that real external delivery
  exists today).
