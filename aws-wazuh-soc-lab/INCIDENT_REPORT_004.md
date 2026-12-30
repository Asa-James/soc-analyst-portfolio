# Incident Report: INCIDENT_REPORT_004 — Simulated EICAR Malware Drop & FIM / AV Triage (`win-target-01`)

- **Status:** Closed (Simulated Lab Exercise)
- **Date (UTC):** 2026-12-28
- **Observation Window (Local / UTC):** Dec 28, 2026 @ 14:17:47 – 14:29:08 local (`2026-12-28T19:17:47Z` – `19:29:08Z` UTC)
- **Affected Host:** `win-target-01` (`10.10.1.234`; public IP redacted)
- **Telemetry / SIEM:** Windows Defender (`Get-MpThreatDetection`), Wazuh (`windows` / `wazuh-fim`), Sysmon (`Sysmon64`)
- **MITRE ATT&CK:** T1204 / Malware Test Artifact (EICAR standard antivirus test file; real-time AV quarantine)

## Executive Summary
During Phase 6A Windows telemetry validation, the benign EICAR standard antivirus test string was written to `C:\LabTest\eicar.com` on `win-target-01`. Windows Defender immediately detected and quarantined the file (`ThreatID 2147519003`, `2026-12-28 19:17:47` UTC) before `Get-FileHash` could compute a SHA-256 digest or Wazuh FIM (`syscheck`) could emit a file-integrity alert. Investigation of the missing Wazuh alerts revealed that `ossec.conf` was not ingesting `Microsoft-Windows-Sysmon/Operational`, which was subsequently added and verified after restarting `WazuhSvc` at `19:28:50` UTC.

## Timeline (UTC / Local)
- `2026-12-28 19:17:47 UTC` (`14:17:47` EST) — EICAR test string written to `C:\LabTest\eicar.com`; Windows Defender immediately flagged and removed it (`ThreatID 2147519003`).
- `2026-12-28 19:22:12 UTC` — Initial Wazuh export (`234` events, `Dec 27 @ 14:21:20` – `Dec 28 @ 14:17:54` local) showed only routine `windows` service/auth events and `10` unrelated `wazuh-fim` registry events (`WdFilter\Security`, `W32Time\Config`); no EICAR, Defender, or Sysmon events appeared.
- `2026-12-28 19:26:16 UTC` — Follow-up Wazuh export (`19` events, `14:08:43` – `14:22:14` local) confirmed no Defender, FIM, or Sysmon alerts for the `14:17:47` local EICAR event.
- `2026-12-28 19:28:50 UTC` — Added `Microsoft-Windows-Sysmon/Operational` (`eventchannel`) to `C:\Program Files (x86)\ossec-agent\ossec.conf`, backed up the original config, and restarted `WazuhSvc` (`pid: 664`).
- `2026-12-28 19:29:08 UTC` (`14:29:08` EST) — Verified live Sysmon ingestion in Wazuh (`events-2026-12-28T19_32_15.122Z.csv`): 2 `low`-severity alerts for `Local accounts listed with net user (Sysmon) - net.exe by SYSTEM`.

## Detection & Triage
- **Sources:**
  - Windows Defender real-time protection (`Get-MpThreatDetection`)
  - Wazuh Windows eventchannel (`Application`, `Security`, `System`, and newly added `Microsoft-Windows-Sysmon/Operational`)
  - Wazuh FIM (`syscheck`, 12-hour scan interval `43200s`)
- **Observed Detections:**
  - `ThreatID 2147519003` — `file:_C:\LabTest\eicar.com` (`12/28/2026 7:17:47 PM` server/UTC)
  - `Local accounts listed with net user (Sysmon) - net.exe by SYSTEM` (`low`, post-fix verification at `14:29:08` local / `19:29:08` UTC)
- **Key Artifacts:**
  - `screenshots/02_wazuh_endpoints_active.png`
  - `screenshots/03_fim_eicar_alert.png`
  - `evidence/05a_sysmon_verification_2026-12-28.csv` (`events-2026-12-28T19_32_15.122Z.csv`)

## Investigation & Scoping
- **Initial Access Assessment:** **Simulated / Authorized lab exercise.** Executed locally via RDP Admin PowerShell on `win-target-01`; no external compromise indicators observed.
- **Host Checks Performed:**
  - Verified `Sysmon64` service status (`Running`)
  - Checked `Get-FileHash` / `Get-ChildItem -Force C:\LabTest` (empty due to Defender quarantine)
  - Audited `C:\Program Files (x86)\ossec-agent\ossec.conf` and `ossec.log`

## Containment, Eradication & Recovery
- **Containment:** Windows Defender real-time protection automatically blocked and quarantined `C:\LabTest\eicar.com`.
- **Eradication:** Verified `C:\LabTest\eicar.com` was no longer present on disk (`Remove-Item` confirmed clean directory state).
- **Recovery / Telemetry Fix:** Added `Microsoft-Windows-Sysmon/Operational` ingestion to `ossec.conf` (with timestamped backup) and restarted `WazuhSvc`, restoring endpoint process telemetry for Phases 6B and 6C.

## Lessons Learned & Detection Gaps
- **Sysmon Ingestion Gap (Resolved):** Having `Sysmon64` installed and running did not automatically forward events into Wazuh; explicit `<localfile>` eventchannel configuration in `ossec.conf` was required.
- **Windows Defender Forwarding Gap:** Defender caught the EICAR artifact (`ThreatID 2147519003`), but Defender operational events were not ingested into Wazuh.
- **FIM Timing / Coverage Gap:** `C:\LabTest` did not generate a `syscheck` alert because Defender preempted the file and `syscheck` relied on a `43200s` scheduled scan rather than real-time monitoring on that directory.
- **Recommended Hardening:** Add `Microsoft-Windows-Windows Defender/Operational` to Wazuh `ossec.conf`, enable real-time FIM on high-risk directories if needed, and keep Sysmon eventchannel collection managed via centralized config/Ansible.
