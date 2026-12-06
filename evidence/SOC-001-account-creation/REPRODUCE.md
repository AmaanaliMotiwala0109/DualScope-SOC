# Reproduce: SOC-001

1. On WIN-VM (as an administrator):
   ```
   net user soctest002 P@ssw0rd123! /add
   ```
2. Confirm in Splunk (HOST, Search & Reporting):
   ```
   index=* host="DESKTOP-L3EG03R" EventCode=4720
   ```
   Expect 1 event with `TargetUserName=soctest002`.
3. Confirm in Wazuh (HOST, Discover):
   ```
   agent.name: WIN-VM AND rule.id: 60109
   ```
   Expect 2 hits (account creation generates a pair of related Windows
   security events under this rule).

See `scenarios/SOC-001-local-account-creation.md` for full write-up.
