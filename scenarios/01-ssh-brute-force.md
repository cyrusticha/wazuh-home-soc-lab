# Scenario 1: SSH brute force on Ubuntu

**Status:** attack run and detected on 29 Dec 2026

**Goal:** show that Wazuh records each failed SSH login and raises one alert when they come quickly from the same address.

**MITRE ATT&CK:** [T1110.001, Password Guessing](https://attack.mitre.org/techniques/T1110/001/)

**Based on:** [Wazuh: detecting a brute-force attack](https://documentation.wazuh.com/current/proof-of-concept-guide/detect-brute-force-attack.html)

## Setup

Wazuh 5.0 does not ship a rule that counts failed logins, so the monitor has to be created first.

1. On Ubuntu, check that SSH accepts passwords:

   ```bash
   sudo sshd -T | grep -i passwordauthentication
   ```

2. In the Wazuh dashboard, go to **Explore > Alerting > Monitors > Create monitor** and create the monitor from Wazuh's guide:

   | Setting | Value |
   | --- | --- |
   | Name | Repeated authentication failures |
   | Type | Per bucket monitor, extraction query editor |
   | Index | `wazuh-findings-v5-*` |
   | Runs | Every 1 minute |
   | Groups by | `wazuh.agent.name` and `source.ip` |
   | Alerts at | 8 or more `authentication-failure` findings in 5 minutes |

   ![The monitor page in Wazuh, enabled, type Per bucket monitor, running every minute](../screenshots/01-monitor-created.png)

   My first version was a Per query monitor by mistake. I deleted it and made it again as a Per bucket monitor, because only that type checks each address separately.

3. On Kali, create a list of 10 wrong passwords:

   ```bash
   printf "wrong%s\n" 1 2 3 4 5 6 7 8 9 10 > ~/poc-passwords.txt
   ```

## Attack

| Item | Value |
| --- | --- |
| Date and start time | 29 Dec 2026, 19:28:54 to 19:29:03 UTC |
| Attacker | Kali, 10.0.50.8 |
| Victim | Ubuntu Server 26.04, 10.0.50.7 |

```bash
hydra -l poc-attacker -P ~/poc-passwords.txt -t 4 ssh://10.0.50.7
```

Hydra's result: 10 login tries for one username, `1 of 1 target completed, 0 valid password found`.

![Hydra's output on Kali, with the start and finish times](../screenshots/01-hydra-result.png)

The first run in the screenshot failed because I typed `-L`, which reads usernames from a file, instead of `-l`, which takes one username. It stopped before attacking anything.

## Expected result

- `Failed authentication attempt` findings with Kali's address in `source.ip`. In **Threat Hunting > Findings**, search for `event.action: authentication-failure`.
- One alert from the monitor in **Explore > Alerting > Alerts**. The alert does not show the source address, so look it up in the findings.
- More findings than attempts. Wazuh's guide says 10 attempts produce about 20 findings, because an unknown user adds extra log lines.

## Detection

![The findings for poc-attacker from the attack, all stamped when the engine came back](../screenshots/01-findings.png)

| Field | Value in the finding |
| --- | --- |
| `event.action` | authentication-failure |
| `source.ip` | 10.0.50.8 |
| User tried | poc-attacker |
| Time of finding | 20:39:29 UTC for this first attack, because the engine was down (see Gaps) |
| Delay after the attack | About 10 seconds for the findings and one minute for the alert, in the repeat attack |

## Investigation

Questions to answer from the logs:

1. How many failures came from this address, and over how long? 10 failed passwords from 10.0.50.8 between 19:28:56 and 19:29:05 UTC, about 9 seconds. They produced 21 authentication failure findings: 10 "Failed password", 5 "Invalid user" and 6 PAM messages.
2. Which usernames did it try, and do any of them exist on the machine? Only `poc-attacker`. Ubuntu logged it as an invalid user, so the account does not exist.
3. Did any login from this address succeed? No. The only accepted SSH login on Ubuntu in the 24 hours searched was user `ubuntu` from 10.0.50.2 at 19:43:37 UTC.
4. What else did this address do before or after? Nothing else in Wazuh's events in the 24 hours searched. After the failures, Ubuntu's SSH server blocked the address for 17 seconds.

![Threat Hunting showing 20 findings for poc-attacker](../screenshots/01-findings.png)

![21 authentication failure findings from 10.0.50.8](../screenshots/01-findings-count.png)

**Verdict:** This is a **true positive**: a real SSH brute-force attempt. On 29 Dec 2026, the host at 10.0.50.8 made 10 rapid password guesses against the SSH service on the Ubuntu server (10.0.50.7) as user `poc-attacker`, all within about 9 seconds. The attack **failed**: every guess was rejected, `poc-attacker` is not a real account on the machine, and no login from that address succeeded. Impact is low because nothing was compromised, but the behaviour is a clear credential access attempt and should not be ignored. **Recommended actions:** confirm `poc-attacker` is not a legitimate account, note the source address 10.0.50.8, and consider automatically blocking an address after a set number of failures (for example with fail2ban or a Wazuh active response) so repeated attempts are stopped without an analyst watching.

## Gaps

Wazuh's analysis engine (`wazuh-manager-analysisd`) was not running during the attack, so the events were refused before they could be decoded. It did not start because of a leftover process ID file from before the restart. The first attack (29 Dec 2026, 19:28:54 UTC) raised no alert until the engine was fixed, about 72 minutes later. Until then, the findings page showed nothing from any time after 18:56 UTC.

| Check | Result |
| --- | --- |
| Did Ubuntu log the attack? | Yes: `Failed password for invalid user poc-attacker from 10.0.50.8`, logged by `sshd-session` |
| Is Ubuntu's clock right? | Yes, UTC |
| Is the agent connected? | Yes, `status='connected'` |
| Is the `system-auth` integration enabled? | Yes, enabled in the Standard space |
| Did the event reach Wazuh's events index? | No. A search for `poc-attacker` over 24 hours found nothing, and no event from any machine was indexed after 18:56:16 UTC |
| Is Wazuh's storage full or blocked? | No, 33% used and no write blocks |
| Is the analysis engine running? | No. Server status shows `wazuh-manager-analysisd` as not ready |
| What does the server log say at the time of the attack? | 19:29:45 UTC: "Downstream call to the engine event ingress failed (connect_failed) for 10 request(s) in the last 91 s; answering 503" |
| When did it stop? | The server restarted at 19:07 UTC after what its log calls an unclean shutdown. The engine wrote no log lines after that restart |

![Ubuntu's log showing the failed logins, and the agent's connected status](../screenshots/01-gap-check.png)

![Server status with wazuh-manager-analysisd not ready](../screenshots/01-gap-engine-not-ready.png)

![Server log showing events refused at the time of the attack](../screenshots/01-gap-server-log.png)

Cause: a known Wazuh bug where a process ID file left by an unclean shutdown makes the server think a service is already running ([wazuh/wazuh issue 41232](https://github.com/wazuh/wazuh/issues/41232)). On this server, the start log at 19:07:23 UTC says `wazuh-manager-analysisd already running...`, and `wazuh-manager-analysisd-3048.pid` is dated 18:52, before that start, while the other process ID files are dated 19:07.

![Start log and process ID files showing the leftover engine file](../screenshots/01-gap-stale-pid.png)

The leftover number, 3048, belonged to a `python3` process by then, not to the engine. I deleted the leftover file and restarted `wazuh-manager`, and the engine started with process ID 29843.

![Deleting the leftover file and restarting Wazuh](../screenshots/01-gap-fix.png)

After the fix, every service on the Server status page showed as ready. The attack events from 19:28 to 19:29 UTC then reached Wazuh at 20:39:29 UTC, and the monitor raised an alert at 20:41 UTC. The detection worked, but more than an hour late because the engine was down.

![Server status with every service ready](../screenshots/01-gap-engine-ready.png)

![The monitor's active alert, with the older error from the deleted monitor below it](../screenshots/01-monitor-alert.png)

Repeat attack, 29 Dec 2026: after restarting all three VMs, the attack ran cleanly at 21:28:34 to 21:28:43 UTC (10 tries, 0 found). With the engine healthy, the findings were processed within about 10 seconds, and the monitor raised an active alert at 21:29 UTC, about one minute after the attack. This is the normal detection time.

![Monitor overview showing one active alert](../screenshots/01-monitor-alert-live.png)

![The active alert, started at 22:29 WAT](../screenshots/01-monitor-alert-live2.png)

Before the restart, a repeat attack had failed with Hydra "No route to host": Ubuntu could not be reached from Kali. The restart cleared it. The cause was not confirmed, because the firewall was not inspected before the restart. The failing `suricata.service` on Ubuntu is a suspected cause only.

The monitor's threshold is also lower than it looks. It counts findings, and 10 guesses made 21 findings, so about 4 or 5 wrong passwords could reach the threshold of 8. I have not tuned it yet.

## Reset

No clean-up was needed on Ubuntu: every guess failed and nothing was changed.
