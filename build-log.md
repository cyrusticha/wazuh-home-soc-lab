# Build log

How I built the lab, written while I did it. Each stage records what I did, what I saw and what went wrong.

Passwords are never recorded here.

| Stage | What it covers | Status |
| --- | --- | --- |
| 1 | Laptop check, lab network, Wazuh server | Done |
| 2 | Wazuh dashboard in the browser, first snapshot | Done, except tracing the first findings |
| 3 | Ubuntu Server with SSH, Apache and the Wazuh agent | Done |
| 4 | Kali on the lab network, connection tests, clean snapshots | Done |
| 5 | Windows Server (phase 2) | Not finished |

## Stage 1: laptop check, network and Wazuh server

**Date:** 27 Dec 2026

**Goal:** a Wazuh server running on its own lab network at a fixed address.

### Planned settings

| Setting | Value | Why |
| --- | --- | --- |
| Network type | VirtualBox NAT Network | The machines can reach each other and the internet, but nothing outside the laptop can reach them |
| Network name and range | SOC-Lab, 10.0.50.0/24, DHCP on | One shared network for the whole lab |
| Wazuh address | 10.0.50.10, reserved | Wazuh puts its address in its security certificates at first start, and agents rely on it |
| Wazuh memory and CPU | 8 GB, 4 cores | Wazuh's docs say this is enough for up to 25 agents |
| Graphics and clock | VMSVGA, hardware clock in UTC | Wazuh's docs say other graphics settings can freeze the window, and the clock can jump without UTC |

### Results

| Step | What I saw | Screenshot |
| --- | --- | --- |
| 1. Laptop check | Intel Core i7-9750H, 6 cores, 12 logical processors, virtualization enabled, 31.7 GB usable memory (25.8 GB in use at the time). Free disk on 29 Dec, after the build: 102 GB on C: and 95.5 GB on D: | `build-01-laptop.png` |
| 3. SOC-Lab network | NAT Network SOC-Lab, 10.0.50.0/24, DHCP enabled, IPv6 off | `build-02-network.png` |
| 4. Wazuh import and settings | 8192 MB memory, 4 processors, 50 GB disk, adapter 1 on NAT Network SOC-Lab. The screenshot shows graphics controller VBoxVGA. On 29 Dec I changed it to VMSVGA and set the hardware clock to UTC with the `VBoxManage modifyvm` command from Wazuh's guide, which ran without errors | `build-03-wazuh-settings.png` |
| 5. Reserved address | The planned 10.0.50.10 was not used. The VM has 10.0.50.4. I reserved 10.0.50.4 for it with `VBoxManage dhcpserver modify --fixed-address`, which ran without errors. After a restart the Ubuntu agent still reached it at 10.0.50.4 | Not needed |
| 6. First start and address | Wazuh OVA 5.0.0. `eth0` has 10.0.50.4/24, and the agent listener certificate lists 10.0.50.4, so agents can verify the server at that address. | `build-04-wazuh-address.png` |

### Problems and fixes

- 28 Dec 2026: the dashboard login page opened, but it rejected the admin password printed by the VM. Fix: I added SSH port forwarding, connected from Windows PowerShell, and copied the generated admin password instead of reading it off the VM screen.


## Stage 2: dashboard in the browser and first snapshot

**Date:** 28 Dec 2026

**Goal:** the Wazuh dashboard open in the laptop's browser, and a clean snapshot to return to.

### Results

| Step | What I saw | Screenshot |
| --- | --- | --- |
| 1. Dashboard home | The Overview page opened at `https://127.0.0.1:8443`, with a "Not secure" certificate warning. 1 of 1 agents active. Findings in the last 24 hours: 0 critical, 0 high, 0 medium, 20 low, 3 informational | `build-05-dashboard.png` (browser bar cropped out) |
| 2. Top MITRE ATT&CK tactics, last 24 hours | Credential Access 15, Privilege Escalation 8, Initial Access 3, Persistence 3, Stealth 3 | Same screenshot |
| 3. Where those findings came from | Not traced | |
| 4. Snapshot `wazuh-working` | Listed in VirtualBox, taken 28/12/2026 02:23. VirtualBox shows it as offline, so it was taken with the VM shut down | `build-06-snapshot.png` |

## Stage 3: Ubuntu Server

**Date:** 28 Dec 2026

**Goal:** an Ubuntu machine on SOC-Lab with SSH, Apache and the Wazuh agent, showing as active in the dashboard.

### Results

| Step | What I saw | Screenshot |
| --- | --- | --- |
| 1. First check | Ubuntu 26.04 LTS. The plan said 24.04, but [Wazuh 5.0 supports agents on both](https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/requirements.html). Two network adapters were on the lab network: `enp0s3` at 10.0.50.7 and `enp0s8` at 10.0.50.6 | `build-07-ubuntu-start.png` |
| 2. One adapter, one reserved address | Only `enp0s3` is left, at 10.0.50.7. Ubuntu runs from its virtual disk (`/dev/mapper/ubuntu--vg-ubuntu--lv`, ext4). I reserved 10.0.50.7 with `VBoxManage dhcpserver modify`, which ran without errors | `build-08-ubuntu-network.png` |
| 3. SSH | `ssh.socket` is active, so SSH is listening and starts when someone connects. A password login to `ubuntu@10.0.50.7`, made from the same machine, worked | `build-08-ubuntu-network.png`, `build-09-ubuntu-services.png` |
| 4. Apache | Apache 2.4.66 is `active` and answers `http://localhost` with `200 OK` | `build-09-ubuntu-services.png` |
| 5. Wazuh agent | The dashboard lists 2 agents, both active on version 5.0.0: `wazuh` (the server's own agent, 127.0.0.1) and `ubuntu-server` (10.0.50.7, Ubuntu 26.04 LTS) | `build-10-ubuntu-agent.png` (browser bar cropped out) |
| 6. Snapshots of both machines | Wazuh: `wazuh-ubuntu-enrolled`, taken 28/12/2026 04:25, with all VMs powered off in the screenshot. Ubuntu: `ubuntu-agent-active`, taken after the automatic updates had finished and `dpkg --audit` printed nothing | `build-11-snapshots.png`, `build-03-wazuh-settings.png` |

### Problems and fixes

- 28 Dec 2026: the agent status file did not exist on Ubuntu. `systemctl status wazuh-agent` showed the agent was installed but `inactive (dead)`, and its log said it would enrol at first start. Fix: enable and start the service.
- 28 Dec 2026: a status check said `connected`, but the prompt showed it had run on the Wazuh server, not on Ubuntu. Fix: check the prompt first, then run it on the right machine.
- 28 Dec 2026: Ubuntu refused `sudo poweroff` because `unattended-upgrades` was installing packages. `systemctl poweroff -i` was also tried while it was running. Fix: wait until the updates had finished, check that `dpkg --audit` printed nothing, then shut down and take the snapshot.


## Stage 4: Kali on the lab network

**Date:** 29 Dec 2026

**Goal:** an attack machine on SOC-Lab at a fixed address that can reach Ubuntu.

### Results

| Step | What I saw | Screenshot |
| --- | --- | --- |
| 1. Address | Kali GNU/Linux Rolling, with `eth0` at 10.0.50.8, the address reserved for it in VirtualBox | `build-12-kali-network.png` |
| 2. Reach Ubuntu | Ping to 10.0.50.7: 3 sent, 3 received, 0% packet loss | `build-12-kali-network.png` |
| 3. Targets | Nmap found port 22 (ssh) and port 80 (http) open on 10.0.50.7 | `build-12-kali-network.png` |
| 4. Attack tool | Hydra is installed at `/usr/bin/hydra` | `build-12-kali-network.png` |
| 5. Clock | Kali was using US Eastern time (EST), while Ubuntu uses UTC. I set Kali to UTC so attack times line up with the logs | No screenshot |
| 6. Snapshot | `kali-ready`, taken 29/12/2026 03:21 | `build-13-kali-snapshot.png` |

