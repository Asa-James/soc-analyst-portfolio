# AWS Wazuh SOC Lab

This is a multi-OS detection, triage, and incident response lab I built on AWS to practice real SOC workflows from end to end. Instead of clicking through the console, I deployed the infrastructure with Terraform, configured Linux monitoring with Ansible, enrolled both an Ubuntu and a Windows Server endpoint into Wazuh 5.0.0, ran six controlled attack simulations, and documented what actually happened—including the gaps and things that didn't fire.

**Deck:** `AWS Wazuh SOC Lab — Executive Portfolio Deck 2.0.pdf`

---

## Lab Stack & Setup

| Component | OS / Type | Role | Private IP | Key Tooling |
| :--- | :--- | :--- | :--- | :--- |
| `wazuh-server` | Ubuntu 24.04 LTS (`t3.large`, 50 GB gp3) | Wazuh SIEM (Manager + Indexer + Dashboard) | `10.10.1.251` (Wazuh v5.0.0) | All-in-one Wazuh 5.0.0 |
| `ubuntu-target-02` | Ubuntu 24.04.5 LTS (`t3.small`, 20 GB gp3) | Linux target endpoint (agent `002`) | `10.10.1.70` | `auditd` (via Ansible), `system-auth`, Wazuh Agent |
| `win-target-01` | Windows Server 2022 Datacenter (`t3.medium`, 30 GB gp3) | Windows target endpoint (agent `001`) | `10.10.1.234` | Sysmon64, Windows Defender, Wazuh Agent |

### Network & Security Group Notes

* **VPC:** `10.10.0.0/16` with one public subnet (`10.10.1.0/24`) in `us-east-1c` (11 Terraform resources total).
* **Access control:** SSH (`22/tcp`), RDP (`3389/tcp`), and the Wazuh Dashboard (`443/tcp`) are locked down to allowlisted `/32` CIDRs via `var.allowed_ips`—nothing is open to `0.0.0.0/0`.
* **Why port `1517`?** Wazuh 5.x uses unified HTTPS agent communication on TCP `1517` (restricted to `10.10.1.0/24`), replacing the legacy 4.x ports `1514`/`1515`.
* **Lab tradeoff:** I kept everything in a single public subnet with `/32` inbound limits instead of adding a NAT Gateway to keep AWS costs low for an ephemeral lab.

### Automation

* **Terraform (`terraform/`):** Creates the VPC, public subnet, Internet Gateway, route table, three security groups (`wazuh_sg`, `linux_sg`, `windows_sg`), and all three EC2 instances. No state files or `.tfvars` are committed.
* **Ansible (`ansible/`):** Installs `auditd`, `audispd-plugins`, and `curl` on Linux endpoints, enables/starts `auditd`, creates `/opt/labtest`, and drops `/etc/audit/rules.d/soc-lab.rules` to watch `/opt/labtest` (`rwxa`) and `/etc/crontab` (`wa`).

---

## Repository Layout

```text
aws-wazuh-soc-lab/
├── ansible/                 # ansible.cfg and playbook.yml for Linux auditd/FIM setup
├── evidence/                # Scrubbed JSON and CSV alert exports (8 files)
├── logs/                    # Terraform apply output and Ansible run log
├── screenshots/             # Triage, EC2, Wazuh, Defender, and containment captures (15 files)
├── terraform/               # VPC, security groups, EC2 instances, outputs, variables
├── INCIDENT_REPORT_001.md   # Linux — Cron persistence (T1053.003)
├── INCIDENT_REPORT_002.md   # Linux — SSH brute-force / auth probes (T1046 / T1110)
├── INCIDENT_REPORT_003.md   # Linux — Local account creation & discovery (T1136.001)
├── INCIDENT_REPORT_004.md   # Windows — EICAR quarantine & Sysmon fix (T1204)
├── INCIDENT_REPORT_005.md   # Windows — Registry Run-key persistence (T1547.001)
├── INCIDENT_REPORT_006.md   # Windows — Scheduled task persistence (T1053.005)
└── AWS Wazuh SOC Lab — Executive Portfolio Deck 2.0.pdf / .pptx
```

*(Note: A few screenshot filenames carry legacy names from the original lab checklist—for example, `01_architecture_diagram.png` shows the AWS security group inbound rules, `03_fim_eicar_alert.png` is Windows Defender Protection History, `04_powershell_hunt_query.png` shows Registry Run-key alerts, and `05_mitre_attack_matrix.png` is the Wazuh Discover table with MITRE columns.)*

---

## Incident Reports Summary

All six scenarios were controlled, authorized lab simulations—no real attacker traffic or live malware.

| Report | Scenario | Host | Date (UTC) | ATT&CK | Severity / Outcome |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [001](https://www.google.com/search?q=INCIDENT_REPORT_001.md) | Linux cron persistence | `ubuntu-target-02` | 2026-12-27 (`19:07–19:08`) | `T1053.003` | High (7 alerts) — scoped & removed |
| [002](https://www.google.com/search?q=INCIDENT_REPORT_002.md) | SSH brute-force / auth probes | `ubuntu-target-02` | 2026-12-28 (`00:35`) | `T1046` / `T1110` | Low — no compromise; gap noted |
| [003](https://www.google.com/search?q=INCIDENT_REPORT_003.md) | Local account creation & discovery | `ubuntu-target-02` | 2026-12-28 (`02:15`) | `T1136.001` | Low — account removed & verified |
| [004](https://www.google.com/search?q=INCIDENT_REPORT_004.md) | EICAR drop & Sysmon ingestion fix | `win-target-01` | 2026-12-28 (`19:17–19:29`) | `T1204` | Quarantined; Sysmon forwarding fixed |
| [005](https://www.google.com/search?q=INCIDENT_REPORT_005.md) | Registry Run-key persistence | `win-target-01` | 2026-12-28 (`19:55–19:59`) | `T1547.001` | Medium/Low — keys removed & verified |
| [006](https://www.google.com/search?q=INCIDENT_REPORT_006.md) | Scheduled task persistence | `win-target-01` | 2026-12-28 (`20:40–20:42`) | `T1053.005` | Medium — task deleted & verified |

---

## Scenario Breakdown

### Linux — `ubuntu-target-02`

* **INCIDENT_REPORT_001 — Cron Persistence (`T1053.003`)**

  * **What happened:** Simulated cron persistence via `sudo` writes to `/etc/crontab` and `/etc/cron.d/lab_persistence_test`. Wazuh generated 7 high-severity alerts across `auditd` and `system-auth`.
  * **Triage & cleanup:** Checked auth logs, sockets (`ss -tupn`), and secondary persistence paths, preserved evidence, then removed the test cron entry and scripts.
  * **Gap found:** Both `auditd` and `system-auth` fired on the exact same `sudo` commands, and running `ausearch` itself tripped a high-severity persistence-path rule. That needs deduplication and allowlisting. Also, because this was an out-of-band lab simulation, there was no initial-access vector.

* **INCIDENT_REPORT_002 — SSH Brute-Force / Auth Probes (`T1046` / `T1110`)**

  * **What happened:** Ran a controlled loop of failed SSH logins against `invalidlabuser` on `ip-10-10-1-70` (agent `002`, local time Dec 27 @ `19:35:20`). Generated pre-auth disconnects and failed login alerts at low severity. Related sudo triage (`T1548.003`) was logged during verification.
  * **Triage & cleanup:** Verified `lastb`, `journalctl`, and `ss -tupn`. Confirmed approved lab probe and no compromise.
  * **Gap found:** Short test loops didn't trigger a `T1110` brute-force correlation alert—Wazuh mapped the `sshd` disconnect to `T1046` instead. Needs a `T1110` threshold/correlation rule and `fail2ban` / rate limiting.

* **INCIDENT_REPORT_003 — Local Account Creation & Discovery (`T1136.001`)**

  * **What happened:** Created temporary account `labtestuser` (UID/GID `1001`) on Ubuntu 24.04.5 LTS (local time Dec 27 @ `21:15:12–21:20:02`). Triggered low-severity `system-auth` and `auditd` alerts.
  * **Triage & cleanup:** Checked `/etc/passwd`, `/etc/group`, and `ss -tulpn`, then deleted the account with `sudo userdel -r labtestuser` and confirmed removal.
  * **Gap found:** `syscheck.path` FIM queries returned zero events for `/etc/passwd`, `/etc/group`, and `/etc/shadow`. Account-creation alerts only came in as low severity, and discovery activity (`T1087.001`) didn't show up in the exported JSON.

### Windows — `win-target-01`

* **INCIDENT_REPORT_004 — EICAR Malware Drop & Sysmon Fix (`T1204`)**

  * **What happened:** Dropped the benign EICAR test file at `C:\LabTest\eicar.com`. Windows Defender quarantined it (`ThreatID 2147519003`) before `Get-FileHash` or Wazuh FIM (`syscheck`, 43200s interval) ran, and no Wazuh FIM or Defender alert fired.
  * **What I fixed:** Checked why endpoint telemetry was missing and found Sysmon64 was running locally but wasn't being forwarded into Wazuh. Added `Microsoft-Windows-Sysmon/Operational` to `ossec.conf` (after backing it up), restarted `WazuhSvc`, and verified live ingestion with a low-severity `net.exe` Sysmon alert.
  * **Remaining gap:** Windows Defender operational events still aren't forwarded to Wazuh, and `C:\LabTest` didn't have real-time FIM enabled.

* **INCIDENT_REPORT_005 — Registry Run-Key Persistence (`T1547.001`)**

  * **What happened:** Simulated persistence with `LabTestUpdater` under `Run` and `RunNotification` (`EC2AMAZ-PAI8UKM`, `HKU\S-1-5-21-3056486236-978855852-95751459-500\...`). Wazuh surfaced 4 medium and 2 low registry alerts tied to `LabTestUpdater`, plus 1 prior low registry hit and 3 informational service events.
  * **Triage & cleanup:** Removed the registry entries with `Remove-ItemProperty` and verified no stray processes remained.
  * **Gap found:** Encoded PowerShell (`-EncodedCommand` / `T1059.001`) didn't appear in the exported alerts, and DQL wildcard searches on `rule.mitre.id` were less reliable than filtering directly on rule titles and artifact names. Next step is enabling PowerShell Script Block Logging (Event ID `4104`).

* **INCIDENT_REPORT_006 — Scheduled Task Persistence (`T1053.005`)**

  * **What happened:** Created a benign scheduled task with `schtasks.exe /Create /TN LabTestHealthCheck /TR C:\Windows\System32\notepad.exe /SC ONCE /ST 23:59 /F`. Triggered a medium Sysmon alert plus informational Network Setup Service events.
  * **Triage & cleanup:** Deleted the task with `schtasks /Delete /F` and verified both that `LabTestHealthCheck` returned `ERROR: The system cannot find the file specified.` and that no stray `notepad.exe` process was running.
  * **Gap found:** In the exported CSV, `check.mitre.tactic.id` and `check.mitre.subtechnique.id` came out blank even though the event matched scheduled task creation.

---

## Gaps & Planned Fixes

| Area | Gap Found | Planned Fix |
| :--- | :--- | :--- |
| **Sysmon ingestion** | Missing from Wazuh despite Sysmon64 running | **Fixed** — added `Microsoft-Windows-Sysmon/Operational` eventchannel to `ossec.conf` and restarted `WazuhSvc` |
| **Defender & PowerShell** | Defender alerts and `-EncodedCommand` missing | Forward Defender channel via Ansible; enable Script Block Logging (Event ID `4104`) |
| **Alert noise (Linux)** | Duplicate `auditd` + `system-auth` alerts; `ausearch` tripped persistence rule | Tune rules to deduplicate and allowlist admin triage commands |
| **SSH detection** | Short failed-login loop mapped to `T1046`, no `T1110` alert | Add `T1110` threshold/correlation rule and `fail2ban` / rate limiting |
| **FIM coverage** | No real-time FIM on `C:\LabTest` or Linux identity files | Enable real-time FIM on key paths and add `/etc/passwd`, `/etc/shadow`, `/etc/sudoers` to `auditd` |
| **Export templates** | Blank MITRE ID columns in CSV export | Fix dashboard export templates / field mappings |

---

## Certifications & Training

* CompTIA Security+
* CompTIA Cloud+
* Cisco Certified Network Associate (CCNA)
* Michigan State University Cybersecurity BootCamp
* CrowdStrike SOAR 100: Falcon Fusion SOAR Fundamentals
* CrowdStrike Falcon Administrator

---

*Built and documented by Noah Asa James. Public IPs, account identifiers, and sensitive local artifacts are scrubbed from this repository.*