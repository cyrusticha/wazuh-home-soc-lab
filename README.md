# Wazuh home SOC lab

A home security operations lab on one Windows laptop. A Wazuh 5.0 server collects logs from an Ubuntu machine while Kali Linux attacks it. A Windows machine is planned next. Each scenario records what Wazuh detected, how I investigated it and what it missed.

**Status:** in progress. The table below shows which scenarios are finished.

## Scenarios

| # | Scenario | MITRE ATT&CK | Status |
| --- | --- | --- | --- |
| 1 | [SSH brute force on Ubuntu](scenarios/01-ssh-brute-force.md) | T1110.001 | Done: detected, attack failed |
| 2 | [SQL injection on Apache](scenarios/02-sql-injection.md) | T1190 | Done: detected, attack failed |
| 3 | [File tampering after login](scenarios/03-file-tampering.md) | T1565.001 | Done: detected, attack worked |
| 4 | [Reverse shell and cron persistence](scenarios/04-reverse-shell-cron.md) | T1059.004, T1053.003 | Done: detected, shell failed, persistence planted but not tested |
| 5 | [RDP brute force and suspicious PowerShell](scenarios/05-rdp-powershell.md) | T1110.001, T1059.001 | Planned, not run |

## Custom detections

| Detection | Type | Status |
| --- | --- | --- |
| [Brute force that succeeds](detections/01-brute-force-success.md) | Alerting monitor, adapted from a Wazuh example | Built, fired on a real attack, two no-alert tests need a retest |
| [Cron job added by a non-admin user](detections/02-cron-non-admin.md) | YAML rule | Built and fired on a test user. One known gap, not fixed yet |

## Lab layout

![Kali attacks the Ubuntu machine, and its agent sends logs to the Wazuh server](screenshots/network-diagram.png)

All machines share one VirtualBox NAT network, 10.0.50.0/24. They can reach each other and the internet, but other devices on my home network cannot reach them.

| Machine | Address | Role |
| --- | --- | --- |
| Wazuh 5.0.0 server | 10.0.50.4 | Collects logs, raises findings, hosts the dashboard |
| Ubuntu Server 26.04 | 10.0.50.7 | Victim with SSH, Apache and the Wazuh agent |
| Kali Linux (rolling) | 10.0.50.8 | Attacker with Hydra 9.5, no agent |

The [build log](build-log.md) records how each machine was set up, and [lessons learned](lessons-learned.md) records what broke.

Times in the scenario and detection pages are UTC unless a page says otherwise. Dashboard screenshots show West Africa Time (WAT, UTC+1), so they read one hour later.

## Safety

The attacks in this repo are only for machines I own, inside this lab network. Do not run these commands against systems you do not own or have written permission to test.
