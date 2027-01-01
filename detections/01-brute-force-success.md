# Detection 1: brute force that succeeds

**Status:** built on 31 Dec 2026. The monitor fired on a real attack. Two of the no-alert tests need a retest (see Tests). Monitor ID `X0WtzKlBNM6Jl6yDMzHA`.

**Type:** Wazuh 5.0 Alerting monitor (per bucket monitor).

**Catches:** one source with at least 5 failed-login findings that then gets in, as the same account, within 10 minutes. The brute-force monitor in scenario 1 counts failures only, so on its own it cannot tell a failed attack from one that worked. This detection adds the "and then succeeded" half.

**Starting point:** Wazuh publishes a version of this monitor as an example in [Correlate findings across events](https://documentation.wazuh.com/current/user-manual/data-analysis/detection-workflow.html#correlate-findings-across-events). This detection starts from that example and makes the change below.

## Change from the example

Wazuh's example groups the findings by **source IP** and **agent**. This version adds a third grouping field, **`user.name`**, so the alert only fires when the account that gets hammered is the same account that logs in.

- Why: it cuts false alarms. Without it, failures against one account plus an unrelated successful login from the same address (for example a shared jump host) would trip the alert. With it, the failures and the success have to belong to the same account to count.
- The cost: it misses an attacker who sprays guesses at one account but logs in with a different one. The clearer signal was preferred, and the gap is noted below.

## Check first

A monitor on findings can only see logins that produce a finding, so I confirmed that first.

1. Logged in to Ubuntu over SSH as normal.
2. In **Threat Hunting > Findings** (index `wazuh-findings-v5*`), searched `event.action: "logged-in"`.
3. Result: successful logins **do** create findings, and each one carries `source.ip` and `user.name` (25+ `logged-in` findings over the last 7 days, all populated). Failed logins create `authentication-failure` findings the same way. So the premise holds.

## Settings

| Setting | Value |
| --- | --- |
| Type | Per bucket monitor, extraction query editor |
| Index | `wazuh-findings-v5-*` |
| Runs | Every 1 minute |
| Window | Last 10 minutes (`{{period_end}}||-10m` to `{{period_end}}`) |
| Groups by | `source.ip`, `wazuh.agent.name`, `user.name` |
| Alerts when | `failed >= 5 && succeeded >= 1 && last_success > first_failure` |
| Severity | 2 (High) |

The exported monitor is in [`01-brute-force-success.json`](01-brute-force-success.json). (Internal auto-generated ids from the dashboard export are left out; the query and trigger are exactly as built and tested.)

### The search query (what it collects)

Looks at the last 10 minutes of findings, keeps only failed and successful logins, and groups them into buckets by source IP + agent + username. For each bucket it counts the failures, counts the successes, and records the time of the first failure and the last success.

### The trigger (when it alerts)

```
params.failed >= 5 && params.succeeded >= 1 && params.last_success > params.first_failure
```

Fires only when a single bucket has 5 or more failures, at least one success, and the success is later than the first failure.

## Tests

The real attack ran from Kali against the real `ubuntu` account, so the failures and the success share one bucket (`ubuntu` + `10.0.50.8` + `ubuntu-server`).

| Test | Expected | Result |
| --- | --- | --- |
| Hydra, 8 wrong passwords for `ubuntu` from Kali, then one real login as `ubuntu` from Kali | Alert | **Pass.** Active alert, severity 2, 4:53 pm WAT, ~1 min after the login (15:51 failures, 15:52 success UTC). See `det-01-alert.png`. |
| Hydra, wrong passwords only, no login after (account `oracle`) | No alert | **Needs retest.** 8 failures for `oracle` from Kali at 16:09 UTC; the monitor stayed at 1 active alert (still the earlier `ubuntu` attack), no new alert for `oracle`. But that earlier alert should have cleared once its findings left the 10-minute window, so this result is not reliable yet. The retest should use an account that exists on Ubuntu, because failures for unknown users can have an empty `user.name` and be skipped. |
| One normal login, no failures | No alert | **Needs retest.** Nothing recorded here shows ordinary logins in the same window. |
| Two mistyped passwords, then a normal login | No alert | Not run. The trigger counts findings, and one wrong password can create more than one, so this has to be tested. |
| Failures against one account, then a login to a different account from the same address | No alert (because of the `user.name` change) | Not run. By design the username grouping puts them in different buckets, so it stays quiet. |

Screenshots in `screenshots/`: `det-01-attack-hydra.png`, `det-01-attack-login.png`, `det-01-monitor.png`, `det-01-alert.png`.

## False positives and limits

- **It counts findings, not passwords.** In scenario 1, 10 wrong passwords made 21 findings, so fewer than five wrong passwords may be enough to reach the threshold of 5.
- **"After the first failure," not "after all five."** The trigger compares `last_success` with `first_failure`, so it only proves the success came after the *first* failure in the window, not after the last one. A sequence of fail, success, then four more fails would also trip it. This is Wazuh's own logic, and I kept it: requiring the success strictly after the last failure would miss real cases, because an attacker's tool often fires a few queued attempts right after it gets in.
- **The 10-minute window.** An attacker who waits longer than 10 minutes between the guesses and the successful login slips under it. Widening the window catches slower attacks but raises the chance of unrelated activity landing in the same bucket.
- **A real user who fumbles.** Someone who mistypes their password several times and then logs in, from the same machine and account, will fire this. That is rare, and arguably still worth a glance, but it is the most likely benign trigger.
- **Blank fields drop out.** The grouping needs `source.ip`, `wazuh.agent.name` and `user.name` all present. Findings missing any of them are skipped by the composite aggregation. I saw this for some failed logins against invalid users, where `user.name` is empty.
- **Account A guessed, account B used.** Because of the username grouping, an attacker who brute-forces one account but logs in with another won't fire this. Wazuh's plain version (group by IP + agent only) would. That trade is noted under "Change from the example".
