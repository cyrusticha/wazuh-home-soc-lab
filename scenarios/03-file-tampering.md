# Scenario 3: File tampering after login

**Status:** attack run and detected on 31 Dec 2026

**Goal:** show who changed a file in a monitored folder, and what they changed.

**MITRE ATT&CK:** [T1565.001, Stored Data Manipulation](https://attack.mitre.org/techniques/T1565/001/)

**Based on:** [Wazuh: file integrity monitoring](https://documentation.wazuh.com/current/proof-of-concept-guide/poc-file-integrity-monitoring.html)

## Setup

1. On Ubuntu, create a test folder and file:

   ```bash
   sudo mkdir -p /opt/soc-lab
   echo "price=100" | sudo tee /opt/soc-lab/config.txt
   ```

2. Add these lines inside the `<syscheck>` block of `/var/ossec/etc/ossec.conf`. The `whodata` setting records the user and process behind each change:

   ```xml
   <directories check_all="yes" report_changes="yes" whodata="yes">/opt/soc-lab</directories>

   <whodata>
     <provider>ebpf</provider>
   </whodata>
   ```

3. Restart the agent, then wait for the first scan to end. Changes made before that are not reported:

   ```bash
   sudo systemctl restart wazuh-agent
   sudo grep "(6009)" /var/ossec/logs/ossec.log
   ```

Done on 30 Dec 2026: the agent restarted at 23:58 UTC, the eBPF health check passed at 23:58:49 and the first scan ended at 23:58:57 UTC.

![The setup commands and the agent log lines](../screenshots/03-setup.png)

## Attack

| Item | Value |
| --- | --- |
| Date and start time | 31 Dec 2026: login 00:03:04, file changed 00:05:15, logout 00:06:34 UTC |
| Attacker | Kali, 10.0.50.8 |
| Victim | Ubuntu Server 26.04, 10.0.50.7 |

```bash
# From Kali, log in with the known password
ssh <USER>@<UBUNTU_IP>

# On Ubuntu, change the file
echo "price=1" | sudo tee /opt/soc-lab/config.txt
```

## Expected result

- A finding titled `Wazuh FIM - File modified - /opt/soc-lab/config.txt`, in **Endpoint security > File Integrity Monitoring > Findings**.
- The user, the process and the changed text in the finding's details.

## Detection

![Kali session changing the file, then logging out](../screenshots/03-attack.png)

![One finding: File modified - /opt/soc-lab/config.txt, level medium](../screenshots/03-finding.png)

![The change itself: price=100 became price=1](../screenshots/03-diff.png)

![The users recorded: ubuntu and root](../screenshots/03-users.png)

| Field | Value in the finding |
| --- | --- |
| Finding title | File modified - /opt/soc-lab/config.txt |
| Severity | medium |
| `source.ip` | Not in this finding. The login event has it: 10.0.50.8 |
| `user.name` | ubuntu (`user.effective.name`: root) |
| Time of finding | 00:05:24 UTC |
| Delay after the attack | About 9 seconds |

## Investigation

How to find this without knowing the attacker's address:

1. In **Threat Hunting > Findings**, search `wazuh.rule.level:(medium or high or critical)`. This left 2 findings from the last 24 hours, one of them the file change.

   ![Two findings of medium level or higher](../screenshots/03-triage.png)

2. Open the finding and note the user (`ubuntu`) and the time (00:05:15 UTC).
3. In **Discover**, on `wazuh-events-v5*`, search `user.name:"ubuntu" and event.action:"logged-in" and source.ip:*`. It showed two logins. The last one before the change came from 10.0.50.8.

   ![The two SSH logins by ubuntu, with their addresses](../screenshots/03-pivot.png)

Questions to answer from the logs:

1. What changed in the file? `price=100` became `price=1` (`file.diff`).
2. Which user and process made the change? It ran through `sudo`, so does the finding show root, the real user or both? Both. `user.name` is ubuntu and `user.effective.name` is root. The process was `tee`, started by `sudo`.
3. Which login came just before it, and from which address? User ubuntu logged in over SSH from 10.0.50.8 at 00:03:04 UTC, about two minutes before the change, and logged out at 00:06:34.

![The login and logout events from 10.0.50.8](../screenshots/03-login.png)

4. Did the same user change anything else? Not checked. Only `/opt/soc-lab` was set up for this test.

**Verdict:** The attack worked, because the attacker achieved their purpose: the price was changed from 100 to 1. Wazuh recorded it.

## Gaps

The file finding does not include the attacker's address. I had to match its user and time to a login event to find it.

## Reset

The test file and the folder monitoring were left in place.
