# Reproduce: SOC-003

**Resource caution:** UBUNTU-AGENT is a 2 vCPU / 3.7 GB VM with a history
of soft lockups under sustained load. Check `uptime` and `free -h` before
running, and keep Hydra throttled (`-t 1 -W 2`, single task, a 2-second
wait between attempts) rather than running an unconstrained brute force.

## From Kali (192.168.56.102)

```bash
uptime; free -h            # sanity check before load
hydra -l bruteuser2 -P /usr/share/wordlists/rockyou.txt -t 1 -W 2 ssh://192.168.56.20
```

## Confirm detection pipeline

```bash
# on WAZUH-SERVER
# 1. per-attempt rule
grep '"id":"5710"' /var/ossec/logs/alerts/alerts.json | tail

# 2. custom aggregation rule
grep -c '"id":"100200"' /var/log/soc_lab_notifications.log
tail -n 5 /var/log/soc_lab_notifications.log
```

In Wazuh Discover:
```
agent.name: ubuntuwazuhagents AND rule.id: 100200
```

In Splunk (HOST):
```
index=* host="ubuntuwazuhagents" source="/var/log/auth.log" ("Failed password" OR "Invalid user")
| rex field=_raw "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| bin _time span=2m | stats count by _time, src_ip | where count>=5
```

See `scenarios/SOC-003-ssh-bruteforce.md` for the full write-up, including
the rule 100200 re-fire bug and its fix.
