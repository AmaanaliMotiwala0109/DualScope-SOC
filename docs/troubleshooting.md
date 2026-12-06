# Troubleshooting Log

This project kept every real infrastructure problem encountered, with root
cause and fix, rather than presenting a clean final state only. A working
lab with documented friction is stronger portfolio evidence of real
hands-on skill than a lab that reads as if nothing ever went wrong.

## 1. Splunk forwarder timeout on port 9997

**Symptom:** Both forwarders (UBUNTU-AGENT, WIN-VM) could not connect to
the HOST indexer on port 9997.
**Root cause:** No inbound Windows Firewall rule on HOST allowing 9997.
**Fix:** Created an inbound allow rule scoped to 192.168.56.0/24.
**Confirmed via:** `Get-NetFirewallRule -DisplayName "Splunk Receiver 9997 (Lab)"`
showed `Enabled: True`.

## 2. Sysmon log read access denied (WIN-VM)

**Symptom:** Splunk Universal Forwarder logged `errorCode=5` (access
denied) trying to read the Sysmon event channel.
**Root cause:** The forwarder's service account
(`NT SERVICE\SplunkForwarder`) was not a member of the local "Event Log
Readers" group.
**Fix:** Added the service account to that group **and restarted the
forwarder service** — group membership does not take effect for an
already-running service.

## 3. Wazuh agent MSI install failed silently (WIN-VM)

**Root cause:** Installer invoked with a misspelled filename
(`wazuh.agent.msi` instead of `wazuh-agent.msi`).
**Fix:** Re-ran with the correct filename, plus `/l*v install.log` for
diagnosis on the retry.

## 4. WAZUH-SERVER boot timeout / soft lockups

**Root cause:** 2 vCPU / 3.7 GB RAM running manager + indexer + dashboard
simultaneously, with zero swap configured.
**Fix:** Added a 2 GB swapfile.
**Sub-issue:** First attempt at making the swapfile persistent across
reboots failed — a typo (`tee /etc/fstat` instead of `/etc/fstab`) created
a bogus file. Fixed by removing `/etc/fstat` and correctly appending the
swap entry to `/etc/fstab`. Verified persistence with `findmnt --verify`
and an actual reboot test.

## 5. Wazuh local-notification integration script repeatedly corrupted

**Symptom:** Editing the integration script over SSH (via heredocs, `sed`,
and `nano` paste) repeatedly produced broken shell syntax — stray quotes,
`TIMESTAMP+...: command not found`, and one case where a script path was
accidentally passed to `sudo -u` as if it were a username.
**Root cause:** Shell quoting/heredoc fragility over an interactive SSH
session, compounded by a more ambitious jq-based version of the script
that had more surface area to corrupt.
**Fix:** Simplified the script to a trivial two-line version
(`cat "$1" >> logfile`) that cannot be corrupted the same way — see
`detections/wazuh/custom-brute-webhook`. Lesson: for scripts edited
interactively over SSH, minimize complexity rather than debugging quoting
indefinitely.

## 6. Wazuh manager failed to restart after adding the integration block

**Root cause:** A typo in the added XML: `<alert_formate>` instead of
`<alert_format>`.
**Confirmed via:** `journalctl -xeu wazuh-manager` showed
`Invalid element in the configuration: 'alert_formate'`.
**Fix:** Corrected the element name with `sed`, confirmed a clean restart.

## 7. WinRM (port 5985) unreachable despite `Enable-PSRemoting -Force`

**Symptom:** `Enable-PSRemoting -Force` reported success on WIN-VM, but
`nc -zv` from Kali still showed port 5985 closed.
**Root cause:** Both WIN-VM network adapters were classified as "Public"
network profile rather than "Private" — Windows silently keeps the WinRM
firewall exception disabled on a Public profile even after
`Enable-PSRemoting`.
**Fix:** `Enable-PSRemoting -Force -SkipNetworkProfileCheck`.
**Confirmed via:** `nc -zv` from Kali showing the port open afterward.
**Scope note:** the WinRM brute-force scenario itself was parked after this
fix (not pursued further); this fix is retained purely as documented,
real troubleshooting.

## 8. False positives from substring process-name matching

**Symptom:** Searches for `powershell.exe` also matched unrelated
processes like `splunk-powershell.exe`, `smartscreen.exe`, and
`backgroundTaskHost.exe`.
**Root cause:** Loose substring matching on the `Image` field.
**Fix:** Switched to exact/anchored field matching (and `pcre2` anchored
patterns in the Wazuh custom rule) instead of unbounded substring search.

## 9. Wrong assumed Splunk sourcetype for Sysmon data

**Assumption:** `XmlWinEventLog:...`
**Actual value:** `WinEventLog:Microsoft-Windows-Sysmon/Operational`
**Fix:** Corrected all SPL queries and the `inputs.conf` stanza to match
the real sourcetype.

## 10. Wazuh does not archive all raw telemetry by default

**Symptom:** Multiple Wazuh searches for raw Sysmon events returned zero
results and were initially misdiagnosed as a forwarding bug.
**Root cause:** Wazuh only stores/indexes events that match a rule — it is
not a full raw-log archive the way Splunk is by default.
**Fix:** Understood as an architectural fact, not a bug; custom rule 100300
was written specifically to give the encoded-PowerShell pattern a matching
rule so it would actually be retained and queryable in Wazuh.

## 11. `auditd` falsely believed to already be installed

**Symptom:** An earlier exchange in this project stated auditd was already
installed on UBUNTU-AGENT.
**Verification:** `which auditctl` returned empty and `systemctl status
auditd` reported "unit not found" — the earlier claim was false.
**Fix:** Properly installed via `apt install auditd`.
**Note:** kept here deliberately as a concrete example of this project's
"never mark anything done without evidence" rule catching a real, specific
discrepancy — not a hypothetical.

## 12. `sed` delimiter collision

**Symptom:** A `sed` command to change `<logall>no</logall>` to `yes`
failed when using `/` as the delimiter, because the replacement text
itself contained `/`-adjacent XML syntax.
**Fix:** Switched the `sed` delimiter to `|`.

## 13. Repeated WAZUH-SERVER / UBUNTU-AGENT terminal confusion

**Symptom:** Multiple commands were run on the wrong VM across this
project, producing confusing or contradictory output that cost several
troubleshooting rounds before being caught.
**Fix:** Added a standing project rule: always confirm the hostname in the
shell prompt before trusting any command's output.

## 14. Credential exposure via accidental logging

**Symptom:** The Splunk forwarder's admin seed password was passed on the
UBUNTU-AGENT command line (`splunk start --seed-passwd <password>`) and
ended up both in shell history and indexed into Splunk via the `auth.log`
sudo-command entry.
**Fix:** The exposed password was rotated immediately. `NOT seed-passwd`
was added to the dashboard's sudo-commands panel search
(`detections/splunk/dashboard-panels.spl`) as a mitigation against the
value resurfacing in future screenshots/evidence.
**Disposition:** treated as a real, if self-inflicted, security incident —
documented rather than quietly scrubbed from history.

## 15. Rule 100200 re-fire scaling with attack duration

See `scenarios/SOC-003-ssh-bruteforce.md` and `detections/wazuh/README.md`
for the full writeup — a pure sliding-window correlation rule re-fired
once per matching event past the threshold rather than once per attack.
Fixed with an `ignore="300"` suppression window.

## 16. Rule 100100 missing file-creation coverage

See `scenarios/SOC-002-file-integrity-monitoring.md` — the custom rule
only matched sid 550 (modified), missing sid 554 (added). Fixed by
extending `<if_sid>` to `550, 553, 554`.
