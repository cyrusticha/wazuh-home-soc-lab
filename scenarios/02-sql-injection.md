# Scenario 2: SQL injection on Apache

**Status:** attack run and detected on 31 Dec 2026 (Lagos time)

**Goal:** show that Wazuh spots an SQL injection attempt in the web server's access log.

**MITRE ATT&CK:** [T1190, Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)

**Based on:** [Wazuh: detecting an SQL injection attack](https://documentation.wazuh.com/current/proof-of-concept-guide/detect-web-attack-sql-injection.html)

## Setup

1. On Ubuntu, add the Apache access log to `/var/ossec/etc/ossec.conf`:

   ```xml
   <ossec_config>
     <localfile>
       <log_format>apache</log_format>
       <location>/var/log/apache2/access.log</location>
     </localfile>
   </ossec_config>
   ```

2. Restart the agent:

   ```bash
   sudo systemctl restart wazuh-agent
   ```

3. Send a normal request from Kali with `curl http://<UBUNTU_IP>/`. In **Explore > Discover**, search for `event.dataset: apache-access` to confirm the log arrives.

## Attack

| Item | Value |
| --- | --- |
| Date and start time | 30 Dec 2026, 23:44:39 UTC in Apache's log (00:44:39 on 31 Dec in Lagos). Kali's clock showed 23:44:37 |
| Attacker | Kali, 10.0.50.8 |
| Victim | Ubuntu Server 26.04 with Apache, 10.0.50.7 |

```bash
date -u; curl -s -o /dev/null -w "%{http_code}\n" "http://10.0.50.7/?id=1%20UNION%20SELECT%201,2,3--"
```

The request is the one in Wazuh's guide. Only the way the output is shown was changed. A normal request to `http://10.0.50.7/` was sent first, at 23:41:44 UTC by Kali's clock. Both returned `200`.

![Kali sending the normal request, then the SQL injection request](../screenshots/02-attack.png)

The page is Apache's default page with no database behind it, so this tests detection only. The attack cannot succeed.

## Expected result

- One finding titled `SQL injection strings in URI - <KALI_IP>`.
- No finding for the normal request.

## Detection

![One finding: SQL injection strings in URI - 10.0.50.8, level high](../screenshots/02-finding.png)

![The finding's details, with the original Apache log line](../screenshots/02-finding-details.png)

The normal request made an event but no finding. Wazuh held two Apache events from Kali and one finding.

![Two Apache events from 10.0.50.8 in Discover](../screenshots/02-events.png)

| Field | Value in the finding |
| --- | --- |
| Finding title | SQL injection strings in URI - 10.0.50.8 |
| Severity | high |
| `source.ip` | 10.0.50.8 |
| `user.name` | Not used: the request had no login |
| Time of finding | 23:44:44 UTC |
| Delay after the attack | About 5 seconds |

## Investigation

Questions to answer from the logs:

1. What was the full request, and what was it trying to do? `GET /?id=1%20UNION%20SELECT%201,2,3--`. It tries to add a second database query to the page's own query, so that the page returns data it should not.
2. What status code did Apache return, and does that mean the attack worked? 200, which means the page opened. It does not show that the attack worked: the normal request and the attack both returned 200, `event.outcome: success` and the same 10,927 bytes, so the injected text changed nothing in the page.

![The normal request and the attack got the same status, size and outcome](../screenshots/02-same-response.png)

3. Did this address send other requests? One: the normal request about three minutes earlier. Wazuh had no other Apache events from it in the 24 hours searched.
4. Is there anything on the server that this request could have reached? No database is connected to this page. It is Apache's default page.

**Verdict:** True positive: 10.0.50.8 sent a real SQL injection request. The attack failed, because the page returned the same response as a normal visit and has no database behind it. Next: check what else that address requested, and block it if it is not an approved test.

## Gaps

The finding says that someone tried, not whether it worked. I had to compare the two responses to answer that. I sent only one simple injection string, so this does not show how Wazuh handles encoded or disguised ones.

## Reset

No clean-up was needed: the request changed nothing on the server.
