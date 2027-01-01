# Detection 2: cron job created by a non-admin user

**Status:** built and tested, 31 Dec 2026. The rule fired on a real test and stayed quiet on the admin control. Integration `cron-non-admin`, detector `cron-non-admin-detector`.

**Type:** Wazuh 5.0 custom rule (YAML), in [02-cron-non-admin.yml](02-cron-non-admin.yml), run by a detector over Sysmon data.

**Catches:** a user who is **not** an administrator running the `crontab` command to install a scheduled job. Editing cron is a common way for an attacker to keep access to a Linux host after they break in ([T1053.003](https://attack.mitre.org/techniques/T1053/003/)).

**Starting point:** this is not a copy of a Wazuh example. Wazuh's built-in ruleset already flags cron changes (see the note on overlap below), but it does so for everyone. This rule adds the "by a non-admin" angle, which is the part that actually looks like an intrusion rather than normal admin work.

## The rule, in plain English

The detection fires when **all** of `selection` is true and **neither** exclusion applies:

- `selection`: a Sysmon process-start event (`event.dataset: sysmon`, `event.action: started`) where `process.name` is `crontab`. That is the moment someone runs the crontab command.
- `not admins`: drop it if `user.name` is `root` or `ubuntu` (my two admin accounts on this lab). Those are expected to manage cron.
- `not listing`: drop it if the command ends in `-l`. This is meant to skip `crontab -l`, which only *reads* the cron table, but it is too loose (see limits).

Severity is **high**, and the title carries the username (`{{user.name}}`), so the alert reads "Cron job created by a non-admin user - analyst" and the triage name tells you who straight away.

## How the event is produced

Cron activity only reaches Wazuh because **Sysmon for Linux** is installed on the Ubuntu agent (set up in [scenario 4](../scenarios/04-reverse-shell-cron.md)). Running `crontab` creates a Sysmon process-start event (`event.dataset: sysmon`, `process.name: crontab`, `event.action: started`, `process.command_line: crontab -`). The "stopped" counterpart of the same process has an empty command line, which is why the rule pins `event.action: started`.

**Worth knowing:** a rule in a *custom* integration can match events that are decoded by Wazuh's *built-in* integration. This rule is custom, but the crontab event is decoded by the standard Sysmon pipeline, and the rule matched it fine. So no custom decoder was needed.

## Build steps (Wazuh 5.0)

All in **Ruleset management**, Draft space first, then promoted.

1. **Integration** (Overview > Integrations > Create): title `cron-non-admin`, category System Activity, enabled.
2. **Rule** (Detection > Rules > Create > YAML editor): chose the `cron-non-admin` integration and pasted the rule from [02-cron-non-admin.yml](02-cron-non-admin.yml). It validated with no errors, level High.
3. **Promote**: Overview > Space actions > Promote, Draft -> Test, then Test -> Custom. A detector only runs rules that live in the Custom space.
4. **Detector** (Detection > Detectors > Create): name `cron-non-admin-detector`, data source `wazuh-events-v5-system-activity`, space Custom, integration `cron-non-admin`, the rule selected, runs every 1 minute. Without a detector the rule never produces a finding.

A detector only sees events that arrive **after** it is created, so the test jobs were run after this point.

## Tests

The attacker was a throwaway non-admin account, `analyst`, created with `sudo useradd -m -s /bin/bash analyst`. It installed a job with `echo '*/14 * * * * /tmp/noop.sh' | sudo -u analyst crontab -`, which runs `crontab` **as** analyst, so Sysmon records `user.name: analyst`.

| Test | Expected | Result |
| --- | --- | --- |
| Non-admin (`analyst`) installs a cron job | Finding from this rule | **Pass.** High finding "Cron job created by a non-admin user - analyst", about 1 min later. See `det-02-cron-findings.png`. |
| Admin (`ubuntu`) installs a cron job | No finding from this rule | **Pass.** `ubuntu`'s crontab *was* recorded as a Sysmon event (7 `started` events over 24h), but this rule produced **zero** findings for it. Across 24h the rule fired exactly once, for `analyst` only. |
| Non-admin lists cron with `crontab -l` | No finding from this rule | Not run. Excluded by design (`not listing`), because the command ends in `-l`. |

The negative test is the important half: it proves the rule discriminates by admin status rather than firing on every cron job.

## Investigation and verdict

**Finding:** "Cron job created by a non-admin user - analyst" (high).

**What the dashboard shows, in order (by real event time, `event.start`, not ingest time):**
1. A new account is created: findings "New user account created" and "Group created - analyst" from the auth log (see `det-02-account-created-findings.png`), plus `useradd` events (`det-02-account-created-events.png`).
2. After that, the same `analyst` account runs `crontab` and installs a job pointing at `/tmp/noop.sh`.

**Why it matters:** a brand-new non-admin account that immediately installs a scheduled task is a classic persistence pattern. The payload sits in `/tmp`, a world-writable scratch directory, which is itself a red flag. The mechanism, cron, re-runs the command on a schedule, which is how an attacker survives a reboot.

**Verdict:** suspicious, worth investigating, not yet proven malicious. The evidence confirms *who* did *what* (a non-admin created a cron job) but not that the scheduled command is harmful. Next steps: read the actual cron contents (`/var/spool/cron/crontabs/analyst`) and the `/tmp/noop.sh` file, confirm whether `analyst` is a sanctioned account, and if not, remove the job and disable the account.

## A note on overlap (don't over-count alerts)

The same `analyst` cron action produced **five** findings, not one (see the `event.dataset` column in `det-02-cron-findings.png`):

- **Four from Sysmon** (`sysmon`): the two built-in "Linux cron/at persistence created" rules, the built-in "Sudo command targeting a persistence path", and this custom rule. These all read the *same* Sysmon telemetry, so they are overlapping coverage of one sensor, not independent evidence. If Sysmon were blind or tampered with, they would all miss it together.
- **One from the OS cron log** (`system-auth`): "Scheduled task modified". That one comes from a different source entirely and does **not** depend on Sysmon, so it is genuine independent confirmation that the cron table changed.

The lesson: count **sensors**, not alerts. Several alerts from one sensor is still one point of failure.

## False positives and limits

- **Admins are a hardcoded list.** The rule trusts `root` and `ubuntu` by name. It cannot read who is actually in the sudo group, so a new legitimate admin would trip it until added, and an attacker who compromises the `ubuntu` account would slip under it.
- **Only covers the `crontab` command.** Writing a job straight into `/etc/cron.d`, `/etc/crontab`, a user's crontab file, or a systemd timer would not run `crontab`, so this rule would not see it. Those need file-integrity monitoring instead.
- **The listing exclusion is too loose.** The rule skips any command ending in `-l`, so installing a job from a file such as `/tmp/job-l` would also be skipped. A later review of the rule found this. It is not fixed or tested yet.
- **Depends on Sysmon.** No Sysmon on the host means no event and no alert.
- **Overlaps the built-in rules** (see above). Its value is the focused non-admin filter, not extra coverage.
- **Service accounts.** Software that installs cron jobs under its own non-admin service account would fire this. On a real host you would add those accounts to the admin exclusion.

## Screenshots

In `screenshots/`: `det-02-cron-findings.png` (the five findings with their data sources), `det-02-account-created-findings.png` (the new-account alerts), `det-02-account-created-events.png` (the `useradd` events).
