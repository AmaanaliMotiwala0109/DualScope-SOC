# Reproduce: SOC-004

## On WIN-VM

```
cmd.exe /c powershell.exe -enc <base64-encoded-command>
```

Example base64 payload (decodes to `Write-Host "soc lab test"`):
```
VwByAGkAdABlAC0ASABvAHMAdAAgACIAcwBvAGMAIABsAGEAYgAgAHQAZQBzAHQAIgA=
```

## Confirm in Wazuh

```
agent.name: WIN-VM AND rule.id: 100300
```

## Confirm in Splunk

```
index=* host="DESKTOP-L3EG03R" sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 CommandLine="*-enc*" ParentImage="*cmd.exe"
```

## Linux-side process auditing (supporting evidence)

```bash
# on UBUNTU-AGENT
apt install -y auditd
auditctl -a always,exit -F arch=b64 -S execve -k soc_exec
# generate an execution, then:
ausearch -k soc_exec -ts recent
```

See `scenarios/SOC-004-encoded-powershell.md` for the full write-up.
