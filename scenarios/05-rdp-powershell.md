# Scenario 5: RDP brute force and suspicious PowerShell

**Status:** planned, not run yet

**Goal:** repeat the brute-force test on Windows, then see how Wazuh handles suspicious PowerShell.

**MITRE ATT&CK:** [T1110.001, Password Guessing](https://attack.mitre.org/techniques/T1110/001/) and [T1059.001, PowerShell](https://attack.mitre.org/techniques/T1059/001/)

**Based on:** [Wazuh: detecting a brute-force attack](https://documentation.wazuh.com/current/proof-of-concept-guide/detect-brute-force-attack.html) and [Wazuh: detecting suspicious PowerShell activity](https://documentation.wazuh.com/current/proof-of-concept-guide/detect-suspicious-powershell-activity.html)

## Setup

1. On Windows, turn on RDP and failed-logon auditing with the commands in the brute-force guide.
2. Turn on PowerShell script block logging and add the PowerShell log to the agent, using the PowerShell guide's Configuration section. Then open a new PowerShell window, because logging applies only to new sessions.
3. On Kali, check that `rdp` is in Hydra's list of services:

   ```bash
   hydra -h | grep "Supported services"
   ```

4. Check that the "Repeated authentication failures" monitor from scenario 1 is still enabled.

## Attack

Not run yet. These are the commands I plan to use:

```bash
# From Kali
hydra -l poc-attacker -P ~/poc-passwords.txt -t 1 rdp://<WINDOWS_IP>
```

```powershell
# On Windows: a harmless encoded command
$c = 'Write-Output "SOC lab test"'
$b = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($c))
powershell.exe -EncodedCommand $b

# On Windows: a harmless script, downloaded as text and run in memory (from Wazuh's guide)
Set-Content -Path C:\Users\Public\hello.ps1 -Value 'Write-Output "Hello from the Wazuh PoC"'
IEX (New-Object Net.WebClient).DownloadString('file:///C:/Users/Public/hello.ps1')
```

## Expected result

- `Logon failed - poc-attacker` findings, one for each attempt, and one alert from the monitor.
- A PowerShell finding for the in-memory script. Its `message` field holds the command.
- Unknown for the encoded command. Wazuh's guide does not test one, so if nothing appears, it goes under Gaps.
