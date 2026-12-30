# Incident Report: INCIDENT_REPORT_006 — Simulated Scheduled Task Persistence & Containment Check (`win-target-01`)

- **Status:** Closed (Simulated Lab Exercise)
- **Date (UTC):** 2026-12-28
- **Observation Window (Local / UTC):** Dec 28, 2026 @ 15:40:17 – 15:42:47 local (`2026-12-28T20:40:17Z` – `20:42:47Z` UTC)
- **Affected Host:** `win-target-01` (`10.10.1.234`; public IP redacted)
- **Telemetry / SIEM:** Wazuh (`system-activity` — `windows` / Sysmon eventchannel; severities: `medium`, `informational`)
- **MITRE ATT&CK:** T1053.005 (Scheduled Task/Job: Scheduled Task — export MITRE ID columns were unpopulated in CSV)

## Executive Summary
During Phase 6C Windows persistence and containment validation, a temporary scheduled task (`LabTestHealthCheck`) targeting `C:\Windows\System32\notepad.exe` was registered via `schtasks.exe` on `win-target-01`. Wazuh captured a `medium`-severity Sysmon alert containing the full `schtasks.exe /Create` command line at `15:40:17` local time (`20:40:17` UTC), followed by an `informational` `Network Setup Service` start event at `15:42:47` local time.

## Timeline (UTC / Local)
- `2026-12-28 20:40:17 UTC` (`15:40:17` EST) — `Scheduled task created with schtasks.exe (Sysmon)` (`medium`) recorded for `LabTestHealthCheck` (`/TR C:\Windows\System32\notepad.exe`, `/SC ONCE /ST 23:59 /F`).
- `2026-12-28 20:42:47 UTC` (`15:42:47` EST) — `System service started - Network Setup Service` (`informational`).
- Post-capture — Exported Wazuh alert CSV/JSON, captured persistence screenshot, deleted `LabTestHealthCheck`, and verified no stray `notepad.exe` process remained.

## Detection & Triage
- **Sources:** Wazuh `system-activity` (`windows` integration ingesting `Microsoft-Windows-Sysmon/Operational`).
- **Observed Alert:** `Scheduled task created with schtasks.exe (Sysmon) - "C:\Windows\system32\schtasks.exe" /Create /TN LabTestHealthCheck /TR C:\Windows\System32\notepad.exe /SC ONCE /ST 23:59 /F` (`medium`).
- **Key Artifacts:**
  - `screenshots/06_persistence_evidence.png`
  - `screenshots/07_containment_verification.png`
  - `evidence/scheduled_task_alert.json` (and supporting `05c_scheduled_task_2026-12-28.csv`)

## Investigation & Scoping
- **Initial Access Assessment:** **Simulated / Authorized lab exercise.** Executed via RDP Admin PowerShell on `win-target-01`; no unauthorized or external activity observed.
- **Host Checks Performed:**
  - Queried Wazuh Threat Hunting for `win-target-01` across the `15:40`–`15:45` local window
  - Confirmed task deletion via `schtasks /Query /TN "LabTestHealthCheck"` and checked running `notepad` processes

## Containment, Eradication & Recovery
- **Preservation:** Exported the Wazuh CSV/JSON and captured `06_persistence_evidence.png`.
- **Eradication:** Removed `LabTestHealthCheck` using `schtasks /Delete /TN "LabTestHealthCheck" /F`.
- **Verification:** Confirmed the scheduled task no longer exists and no `notepad.exe` process was running (`07_containment_verification.png`).

## Lessons Learned & Detection Gaps
- **Export Metadata Gap:** `check.mitre.tactic.id` and `check.mitre.subtechnique.id` were blank in the exported CSV even though the Sysmon rule clearly matched scheduled-task creation.
- **Recommended Hardening:** Alert on `schtasks.exe /Create` invocations pointing to user-writable or LOLBin targets (`notepad.exe`), and verify MITRE field mapping in the Wazuh export template.
