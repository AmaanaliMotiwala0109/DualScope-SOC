# Architecture

## Hosts

| Host | Role | OS | Networks |
|---|---|---|---|
| **HOST** | Splunk Enterprise (indexer/search head), Wazuh dashboard access | Windows (physical/host machine) | 192.168.56.0/24 (VirtualBox host-only) |
| **WAZUH-SERVER** | Wazuh manager + indexer + dashboard (all-in-one) | Ubuntu | 192.168.56.0/24 (host-only), 192.168.100.0/24 (internal, to agent) |
| **UBUNTU-AGENT** | Wazuh agent, Splunk Universal Forwarder | Ubuntu | 192.168.56.0/24 (host-only/NAT), 192.168.100.0/24 (internal) |
| **WIN-VM** | Wazuh agent + Sysmon, Splunk Universal Forwarder | Windows 10 | 192.168.56.0/24 (host-only), NAT |
| **Kali** | Attacker | Kali Linux | 192.168.56.0/24 (host-only) |

Resource note: WAZUH-SERVER and UBUNTU-AGENT both run on 2 vCPU / 3.7 GB VMs.
WAZUH-SERVER required a 2 GB swapfile to avoid soft lockups under the
manager + indexer + dashboard combined load (see `troubleshooting.md`).

## Network diagram

```
                    192.168.56.0/24  (VirtualBox host-only)
     ┌───────────┐        │        ┌──────────────┐       ┌─────────┐
     │   HOST    │────────┼────────│  WAZUH-SERVER│───┐   │  Kali   │
     │  Splunk   │        │        │ manager+idx  │   │   │attacker │
     │ Enterprise│        │        │  +dashboard  │   │   │.56.102  │
     │  :9997    │        │        └──────────────┘   │   └────┬────┘
     └─────┬─────┘        │                            │        │
           │          192.168.100.0/24 (internal)      │        │
           │                │                          │        │
     ┌─────┴──────┐   ┌─────┴────────┐                  │        │
     │  WIN-VM    │   │ UBUNTU-AGENT │──────────────────┘        │
     │ Sysmon +   │   │ wazuh-agent +│                            │
     │ UF + agent │   │ splunk UF    │◄───────────────────────────┘
     └────────────┘   └──────────────┘        SSH brute force (22)
```

## Data flow: Splunk path

```
WIN-VM (Sysmon, Security log)  ─┐
                                 ├─► Splunk Universal Forwarder ─► :9997 ─► HOST (Splunk indexer/search head)
UBUNTU-AGENT (auth.log, syslog) ─┘
```

- `inputs.conf` on each forwarder defines which Windows Event Log
  channels / Linux log files to watch and which sourcetype to tag them with.
- `outputs.conf` points both forwarders at `192.168.56.1:9997` (HOST).
- A Windows Firewall inbound rule on HOST, scoped to 192.168.56.0/24, is
  required for the forwarders to actually reach port 9997 (see
  `troubleshooting.md`).

## Data flow: Wazuh path

```
WIN-VM (Sysmon, Security log)   ─┐
UBUNTU-AGENT (auth.log, syscheck,─┤─► wazuh-agent ─► WAZUH-SERVER (manager)
 auditd)                          │      │
                                   │      ├─► decoders/rules evaluate every event
                                   │      ├─► rule-matched events → alerts.json + indexer
                                   │      └─► rule 100200 matches → integration script
                                   │             → /var/log/soc_lab_notifications.log
                                   └─► HOST (Wazuh dashboard, read-only access)
```

Key architectural fact that shaped several scenarios: **Wazuh does not
archive/index all raw telemetry by default** — only events that match a
rule are stored. This is why SOC-004 cross-checks against Splunk's raw
Sysmon stream (which forwards everything) to confirm telemetry really was
reaching the pipeline, independent of whether a given Wazuh rule matched
it.

## Detection logic placement

| Capability | Splunk | Wazuh |
|---|---|---|
| Account creation (Windows) | Custom SPL + scheduled alert | Built-in rule 60109 |
| File Integrity Monitoring | Not implemented (out of scope) | Native `syscheck`, custom rule 100100 |
| SSH brute force | Custom SPL + scheduled alert | Built-in rule 5710 + custom rule 100200 |
| Encoded PowerShell | Custom SPL (ad hoc) | Custom rule 100300 |
| Automated notification | Scheduled alert (email-capable, not configured — see `LIMITATIONS.md`) | Custom integration script, appends to a local notification log (not an external webhook — see `detections/wazuh/README.md`) |
| Vulnerability scanning | Not implemented | Built-in Vulnerability Detection module |
