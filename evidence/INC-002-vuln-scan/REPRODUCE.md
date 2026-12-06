# Reproduce: INC-002 (Vulnerability Detection burst)

Wazuh's Vulnerability Detection module (enabled against the default
feed) scans installed package inventories against known-CVE data on a
schedule. No manual trigger is required beyond enabling the module and
letting a scan cycle complete.

View results in the Wazuh dashboard: **Vulnerability Detection → Dashboard**,
filtered to `agent.name: ubuntuwazuhagents`.

At the time of the Dec 2026 scan: 43 Critical, 1,143 High, 1,860 Medium,
399 Low severity findings, concentrated in outdated kernel packages
(`linux-image-6.8.0-147-generic`, `linux-image-6.8.0-151-generic`) on
Ubuntu 24.04.5 LTS.

See `incidents/INC-002-vulnerability-scan-burst.md` for the full write-up.
