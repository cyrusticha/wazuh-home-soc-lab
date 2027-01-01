# Lessons learned

## What broke and how I fixed it

| Date | What happened | Cause | Fix |
| --- | --- | --- | --- |
| 28 Dec 2026 | The Ubuntu agent was installed but not running | The service had never been started | Enabled and started it |
| 29 Dec 2026 | A real attack raised no alert until the engine was fixed, about 72 minutes later | Wazuh's analysis engine was down after an unclean shutdown left an old process ID file ([issue 41232](https://github.com/wazuh/wazuh/issues/41232)) | Deleted the old file and restarted Wazuh. I now shut the server down cleanly |
| 29 Dec 2026 | Kali could not reach Ubuntu | Not confirmed | Restarting all three machines cleared it |
| 31 Dec 2026 | Sysmon would not reinstall on Ubuntu | A damaged library file | Restored a snapshot and installed it again |

## What the detections did not show

- An SQL injection finding shows that someone tried, not that it worked.
- A file change finding names the user but not the address they came from. That took a second search.
- Several findings from Sysmon are still one source. If Sysmon is off, they all disappear together.

## What comes next

Scenario 5: an RDP brute force and suspicious PowerShell on Windows.
