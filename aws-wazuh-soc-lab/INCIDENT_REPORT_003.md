# Incident Report: INCIDENT_REPORT_003 — Simulated Local Account Creation & Discovery (`ubuntu-target-02`)

- **Status:** Closed (Simulated Lab Exercise)
- **Date (UTC):** 2026-12-28
- **Observation Window (Local / UTC):** Dec 27, 2026 @ 21:15:12 – 21:20:02 local (`2026-12-28T02:15:05.000Z` – `02:15:12.188Z` UTC for account creation; `21:20:02` local follow-on `sudo` triage)
- **Affected Host:** `ubuntu-target-02` (`ip-10-10-1-70`, agent `002`, Ubuntu 24.04.5 LTS; public IP redacted)
- **Telemetry / SIEM:** Wazuh (`system-activity` — `system-auth` and `auditd`, severity: `low`)
- **MITRE ATT&CK:** T1136.001 (Create Account: Local Account — `TA0003` Persistence); related `sudo`/discovery context (T1087.001 not explicitly tagged in exported JSON)

## Executive Summary
During Phase 5C Linux account-creation and discovery validation, creating temporary account `labtestuser` on `ubuntu-target-02` generated `system-auth` and `auditd` findings on December 27, 2026 at `21:15:12` local (`02:15:12 UTC` on Dec 28), including `New user account created`, `Group created - labtestuser`, and `Sudo command executed - ubuntu`. Wazuh tagged the exported JSON finding under `T1136.001` (UID/GID `1001`, `/bin/bash`, `/home/labtestuser`). Evidence was captured prior to cleanup, eradication removed the account and home directory, and no `syscheck` FIM events appeared for `/etc/passwd`, `/etc/group`, or `/etc/shadow` in the query window.

## Timeline (UTC / Local)
- `2026-12-28 02:15:05.000 UTC` — `useradd[107443]` created `labtestuser` (`UID=1001`, `GID=1001`, `/home/labtestuser`, `/bin/bash`, `from=/dev/pts/2`).
- `2026-12-28 02:15:12.188 UTC` (`Dec 27 @ 21:15:12` local) — Wazuh indexed `New user account created`, `Group created - labtestuser`, and `sudo` execution events across `system-auth` and `auditd`.
- `21:15:32` local — Follow-on `Sudo command executed - ubuntu` recorded in `system-auth` and `auditd`.
- `21:20:02` local — Additional `Sudo command executed - ubuntu` triage activity observed across `system-auth` and `auditd`.
- Post-capture — Exported `user_creation_alert.json`, saved screenshots, and ran `sudo userdel -r labtestuser` with verification checks.

## Detection & Triage
- **Sources:** Wazuh `system-activity` integrations (`system-auth` and `auditd`), rated `low`.
- **Observed Alerts:**
  - `New user account created` (`system-auth`, `useradd` PID `107443`, `T1136.001`)
  - `Group created - labtestuser` (`system-auth` and `auditd`)
  - `Sudo command executed - ubuntu` (`system-auth` and `auditd`)
- **Key Artifacts:**
  - `screenshots/02c_ubuntu_user_creation_alert.png`
  - `screenshots/02c_ubuntu_user_creation_auditd_alert.png`
  - `evidence/user_creation_alert.json`

## Investigation & Scoping
- **Initial Access Assessment:** **Simulated / Authorized lab exercise.** Executed from an active `ubuntu` session (`pts/2`) with no external compromise indicators observed
- **Host Checks Performed:**
  - Account & group inspection (`grep labtestuser /etc/passwd /etc/group`)
  - Host/network discovery commands (`whoami`, `id`, `uname -a`, `ss -tulpn`, `cat /etc/crontab`)
  - Post-removal verification (`grep -E '^labtestuser:' /etc/passwd /etc/group`, `ls -la /home`)

## Containment, Eradication & Recovery
- **Preservation:** Exported `user_creation_alert.json` and captured both `02c` Threat Hunting screenshots prior to account removal.
- **Eradication:** Removed `labtestuser` and its home directory via `sudo userdel -r labtestuser`.
- **Verification:** Confirmed `labtestuser` no longer exists in `/etc/passwd`, `/etc/group`, or `/home`, and no follow-on unauthorized account creation occurred.

## Lessons Learned & Detection Gaps
- **FIM Coverage Gap:** `syscheck.path` queries for `/etc/passwd`, `/etc/group`, and `/etc/shadow` returned no entries during the window, so identity-file FIM needs explicit verification/tuning.
- **MITRE & Severity Tuning:** Local account creation (`T1136.001`) surfaced at `low` severity and `T1087.001` did not appear on discovery queries; consider elevating `useradd` alerts and correlating with subsequent `sudo` or recon commands.
