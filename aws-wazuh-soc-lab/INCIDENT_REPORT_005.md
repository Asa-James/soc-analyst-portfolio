# Incident Report: INCIDENT_REPORT_005 — Simulated Registry Run-Key Persistence & Encoded PowerShell Triage (`win-target-01`)

- **Status:** Closed (Simulated Lab Exercise)
- **Date (UTC):** 2026-12-28
- **Observation Window (Local / UTC):** Dec 28, 2026 @ 14:55:21 – 14:59:02 local (`2026-12-28T19:55:21Z` – `19:59:02Z` UTC)
- **Affected Host:** `win-target-01` (`EC2AMAZ-PAI8UKM`, `10.10.1.234`; public IP redacted)
- **Telemetry / SIEM:** Wazuh (`system-activity` — `windows` / Sysmon eventchannel; severities: `informational`, `low`, `medium`)
- **MITRE ATT&CK:** T1547.001 (Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder — mapped as `Persistence, Privilege Escalation` / `Boot or Logon Autostart Execution` and `Modify Registry` in Wazuh); T1059.001 (PowerShell — no matching alert observed in export)

## Executive Summary
During Phase 6B Windows persistence and execution validation, a benign Base64-encoded PowerShell command and a temporary registry Run-key entry (`LabTestUpdater`) were executed on `win-target-01`. Wazuh captured six registry-modification alerts (four `medium`, two `low`) tied to `LabTestUpdater` under `Run` and `RunNotification` between `14:58:42` and `14:59:02` local time (`19:58:42`–`19:59:02 UTC`), along with one prior `low` registry event and three `informational` service events. No `-EncodedCommand` PowerShell process-create events appeared in the exported telemetry.

## Timeline (UTC / Local)
- `2026-12-28 19:55:21 UTC` (`14:55:21` EST) — Background service start/stop events recorded (`Software Protection`, `Microsoft Passport Container`).
- `2026-12-28 19:57:32 UTC` (`14:57:32` EST) — `Windows registry key or value modified - EC2AMAZ-PAI8UKM` (`low`).
- `2026-12-28 19:58:42 UTC` (`14:58:42` EST) — `LabTestUpdater` created under `HKU\S-1-5-21-3056486236-978855852-95751459-500\Software\Microsoft\Windows\CurrentVersion\Run`; triggered `medium` Registry Run-key and Sysmon autostart alerts plus a `low` registry-modified alert.
- `2026-12-28 19:59:02 UTC` (`14:59:02` EST) — Follow-on `RunNotification\LabTestUpdater` modification triggered matching `medium` Registry Run-key / Sysmon autostart alerts and a `low` registry-modified alert.
- Post-capture — Exported Wazuh alert CSV/JSON, captured hunt and MITRE views, and removed `LabTestUpdater` from the Run key.

## Detection & Triage
- **Sources:** Wazuh `system-activity` (`windows` integration ingesting Sysmon/Windows eventchannel), rated `informational`, `low`, and `medium`.
- **Observed Alerts:**
  - `Registry Run key persistence set - HKU\...\Run\LabTestUpdater` (`medium`)
  - `Run key or Winlogon autostart value set (Sysmon) - HKU\...\Run\LabTestUpdater` (`medium`)
  - `Registry Run key persistence set - HKU\...\RunNotification\LabTestUpdater` (`medium`)
  - `Run key or Winlogon autostart value set (Sysmon) - HKU\...\RunNotification\LabTestUpdater` (`medium`)
  - `Windows registry key or value modified - EC2AMAZ-PAI8UKM` (`low`, 3 events)
- **Key Artifacts:**
  - `screenshots/04_powershell_hunt_query.png`
  - `screenshots/05_mitre_attack_matrix.png`
  - `evidence/persistence_alert.json` (and supporting `events-2026-12-28T20_02_11.078Z.csv`)

## Investigation & Scoping
- **Initial Access Assessment:** **Simulated / Authorized lab exercise.** Executed via RDP Admin PowerShell on `win-target-01`; no external intrusion indicators observed.
- **Host Checks Performed:**
  - Queried Wazuh Threat Hunting for `win-target-01` across the `14:55`–`15:00` local window
  - Verified MITRE tactic/technique column mappings in the hunt table (`Persistence, Privilege Escalation`, `Persistence, Defense Impairment`, `Impact`)
  - Checked `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run` (and `RunNotification`) for residual entries

## Containment, Eradication & Recovery
- **Preservation:** Exported the `10`-event Wazuh CSV/JSON and captured the hunt/MITRE screenshots prior to cleanup.
- **Eradication:** Removed `LabTestUpdater` via `Remove-ItemProperty` on `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run` and confirmed no stray test process remained.
- **Verification:** Confirmed the Run key no longer contained `LabTestUpdater` and no follow-on persistence alerts occurred.

## Lessons Learned & Detection Gaps
- **PowerShell Telemetry Gap (`T1059.001`):** `-EncodedCommand` execution did not surface in the exported alerts, indicating either Sysmon config filtering on short benign PowerShell invocations or a lack of dedicated PowerShell script-block/module rule coverage.
- **Query Syntax Note:** DQL wildcard searches on `rule.mitre.id` were less reliable than filtering by rule title/artifact names (`LabTestUpdater`, `RunNotification`) and viewing the MITRE columns directly.
- **Recommended Hardening:** Review Sysmon Event ID 1 exclusions for `powershell.exe`, enable PowerShell Script Block Logging (Event ID 4104), and alert on unexpected `Run` / `RunNotification` writes for non-SYSTEM users.
