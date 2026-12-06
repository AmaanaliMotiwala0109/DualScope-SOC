# Reproduce: SOC-002

## Linux (UBUNTU-AGENT)

```bash
cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.before-fim
mkdir -p /opt/soclab_fim
sed -i 's|<directories>/bin,/sbin,/boot</directories>|&\n  <directories realtime="yes" check_all="yes">/opt/soclab_fim</directories>|' /var/ossec/etc/ossec.conf
systemctl restart wazuh-agent
systemctl is-active wazuh-agent   # expect: active

# generate lifecycle events
echo "one" > /opt/soclab_fim/test.txt
echo "two" >> /opt/soclab_fim/test.txt
rm /opt/soclab_fim/test.txt
```

Confirm full lifecycle in alerts.json (on WAZUH-SERVER):
```bash
grep '"syscheck"' /var/ossec/logs/alerts/alerts.json | grep "soclab_fim" | tail -n 3 \
  | python3 -c "import sys,json; [print(json.loads(l)['rule']['id'], json.loads(l)['rule']['level'], json.loads(l)['rule']['description'], json.loads(l)['syscheck']['event']) for l in sys.stdin]"
```
Expect three lines: `554 ... added`, `550 ... modified`, `553 ... deleted`.

Confirm custom rule 100100 (after the sid 550/553/554 fix) in Wazuh Discover:
```
agent.name: ubuntuwazuhagents and rule.id: 100100
```

## Windows (WIN-VM)

Monitored path: `C:\soclab_fim\` (configured via the Wazuh Windows agent's
`ossec.conf`, same `<directories realtime="yes">` pattern).

```
agent.name: WIN-VM and syscheck.path: *soclab_fim*
```

See `scenarios/SOC-002-file-integrity-monitoring.md` for full write-up.
