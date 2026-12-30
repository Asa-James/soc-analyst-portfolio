# Incident Report: INCIDENT_REPORT_001 — Simulated Linux Cron Persistence (`ubuntu-target-02`)

- **Status:** Closed (Simulated Lab Exercise)
- **Date (UTC):** 2026-12-27
- **Observation Window (UTC):** 2026-12-27 19:07:09 – 19:08:29
- **Affected Host:** `ubuntu-target-02` (sanitized; public IP redacted)
- **Telemetry / SIEM:** Wazuh (`system-activity` — `auditd` and `system-auth`, severity: `high`)
- **MITRE ATT&CK:** T1053.003 (Scheduled Task/Job: Cron)

## Executive Summary
During Phase 5A Linux telemetry validation, a benign cron-persistence simulation and baseline `auditd`/FIM checks generated seven high-severity Wazuh alerts across `auditd` and `system-auth` on `ubuntu-target-02` between `19:07:09` and `19:08:29 UTC` on December 27, 2026. The detections captured sudo activity against `/etc/crontab` and `/etc/cron.d/lab_persistence_test`. Scoping checks found no corroborating external compromise indicators, and eradication removed the simulated artifacts with post-cleanup verification.

## Timeline (UTC)
- `2026-12-27 19:07:09.430` — High-severity `auditd` and `system-auth` alerts fired for `sudo` `touch /etc/crontab` (`ubuntu-target-02`).
- `2026-12-27 19:07:19.476` — High-severity `auditd` and `system-auth` alerts fired for `sudo` `ausearch -f /etc/crontab -ts recent` (`ubuntu-target-02`).
- `2026-12-27 19:08:29.570` — High-severity `auditd` and `system-auth` alerts fired for `sudo` `tee /etc/cron.d/lab_persistence_test` (`ubuntu-target-02`).
- `19:08+` — Verified events in Wazuh Threat Hunting and captured alert table/evidence.
- `19:08+` — Performed host scoping checks (auth logs, active sessions, alternate persistence locations).
- `19:08+` — Eradicated `/etc/cron.d/lab_persistence_test`, `/opt/labtest/benign_cron_check.sh`, `/opt/labtest/fim_test.txt`, and `/tmp/benign_cron.log`.
- `19:08+` — Verified no re-creation or follow-on `auditd`/FIM changes.

## Detection & Triage
- **Sources:** Wazuh `system-activity` integrations (`auditd` and `system-auth`), all rated **high**.
- **Observed Alerts:**
  - `Sudo command targeting a persistence path - /usr/bin/touch /etc/crontab` (`system-auth`)
  - `Sudo command targeting a persistence path - touch /etc/crontab` (`auditd`, 2 events at `19:07:09.430665906` and `19:07:09.430663658`)
  - `Sudo command targeting a persistence path - /usr/sbin/ausearch -f /etc/crontab -ts recent` (`system-auth`)
  - `Sudo command targeting a persistence path - ausearch -f /etc/crontab -ts recent` (`auditd`)
  - `Sudo command targeting a persistence path - /usr/bin/tee /etc/cron.d/lab_persistence_test` (`system-auth`)
  - `Sudo command targeting a persistence path - tee /etc/cron.d/lab_persistence_test` (`auditd`)
- **Key Artifacts:**
  - `/etc/crontab`
  - `/etc/cron.d/lab_persistence_test`
  - `/opt/labtest/fim_test.txt`
  - `/opt/labtest/benign_cron_check.sh`
  - `/tmp/benign_cron.log`

## Investigation & Scoping
- **Initial Access Assessment:** **Unknown / Out-of-band simulation.** No exposed exploit or verified intrusion path existed in this exercise; this limitation is intentionally recorded rather than inferred.
- **Host Checks Performed:**
  - Login/auth history (`last`, `lastb`, SSH journal/`auth.log`)
  - Active network connections and listening sockets (`ss -tupn`, `who`)
  - Secondary persistence checks (user crontabs, `/etc/cron*`, systemd timers, `~/.ssh/authorized_keys`)

## Containment, Eradication & Recovery
- **Preservation:** Exported the Wazuh alert table/timestamps and sanitized evidence prior to cleanup.
- **Eradication:** Removed `/etc/cron.d/lab_persistence_test`, `/opt/labtest/benign_cron_check.sh`, `/opt/labtest/fim_test.txt`, and `/tmp/benign_cron.log` on `ubuntu-target-02`.
- **Verification:** Re-checked `auditd` status, confirmed absence of the test files/cron entry, and monitored for recurrence.

## Lessons Learned & Detection Gaps
- Deleting files alone does not prove containment; preserving volatile/alert evidence and documenting attribution gaps is essential.
- **Alert Noise / Deduplication:** `auditd` and `system-auth` both fired on the same `sudo` actions (and `ausearch` itself triggered a high-severity persistence-path rule), showing a need for rule tuning, allowlisting benign SOC inspection commands, and correlating with parent-process and SSH auth telemetry.
