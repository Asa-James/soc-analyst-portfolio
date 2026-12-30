# Incident Report: INCIDENT_REPORT_002 — Simulated SSH Brute-Force / Auth Probes (`ubuntu-target-02`)

- **Status:** Closed (Simulated Lab Exercise)
- **Date (UTC):** 2026-12-28
- **Observation Window (Local / UTC):** Dec 27, 2026 @ 19:35:20 local (`2026-12-28T00:35:16.000Z` – `00:35:20.236Z` UTC)
- **Affected Host:** `ubuntu-target-02` (`ip-10-10-1-70`, agent `002`; public IP redacted)
- **Telemetry / SIEM:** Wazuh (`system-activity` — `system-auth` and `auditd`, severity: `low`)
- **MITRE ATT&CK:** T1046 (Network Service Discovery — experimental rule match); T1110 (Brute Force — no correlation rule triggered in short test window); related host triage context: T1548.003 (Sudo and Sudo Caching)

## Executive Summary
During Phase 5B Linux authentication telemetry validation, a controlled SSH test loop targeting `invalidlabuser` on `ubuntu-target-02` generated low-severity `system-auth` and `auditd` findings on December 27, 2026 at `19:35:20` local (`00:35:20 UTC` on Dec 28). Wazuh recorded pre-authentication disconnects and failed attempts from the lab controller IP, tagging the exported JSON finding under T1046 rather than T1110. Scoping checks confirmed expected lab origin, and a separate `sudo` triage export (`auditd`/auth) documented host-side inspection activity.

## Timeline (UTC / Local)
- `2026-12-28 00:35:16.000 UTC` — `sshd[105934]` recorded pre-authentication disconnect for `invalidlabuser` on port `35746`.
- `2026-12-28 00:35:20.236 UTC` (`Dec 27 @ 19:35:20` local) — Wazuh indexed `SSH connection closed before authentication` and `Failed authentication attempt - invalidlabuser` / `(invalid user)` rows.
- `19:35+` — Verified findings in Threat Hunting, captured `02b_ubuntu_ssh_bruteforce_alert.png`, and exported `ssh_bruteforce_alert.json`.
- `00:05:27–00:05:29 UTC` (separate triage capture) — `sudo` `systemctl status auditd --no-pager` recorded under `T1548.003` (`TA0004`).

## Detection & Triage
- **Sources:** Wazuh `system-activity` integrations (`system-auth` and `auditd`), all rated `low`.
- **Observed Alerts:**
  - `SSH connection closed before authentication - <REDACTED_IP>` (`system-auth`, `T1046` in exported JSON)
  - `Failed authentication attempt - invalidlabuser` (`system-auth`)
  - `Failed authentication attempt - (invalid user)` (`auditd`)
- **Key Artifacts:**
  - `screenshots/02b_ubuntu_ssh_bruteforce_alert.jpeg` (sanitized before Git push)
  - `evidence/ssh_bruteforce_alert.json` (sanitized before Git push)
  - `evidence/02b_ubuntu_sudo_triage.json` (supporting `sudo` triage context)

## Investigation & Scoping
- **Initial Access Assessment:** **Simulated / Authorized lab probe.** Source IP matched the approved `/32` lab controller allowlist; no compromise or lateral movement observed.
- **Host Checks Performed:**
  - Failed login & SSH journal review (`lastb`, `journalctl -u ssh -n 30 --no-pager`)
  - Active socket verification (`ss -tupn`)
  - Supporting `sudo` audit review (`systemctl status auditd --no-pager`)

## Containment, Eradication & Recovery
- **Preservation:** Exported matching `sshd` JSON and screenshot prior to redaction.
- **Eradication / Containment:** No active session to terminate; confirmed SSH remains key-based and restricted to approved `/32` security group rules.
- **Verification:** Confirmed no unauthorized accounts or successful logins followed the probe window.

## Lessons Learned & Detection Gaps
- Short test loops did not trigger a `T1110` brute-force correlation rule; Wazuh mapped the `sshd` disconnect to `T1046`.
- **Recommended Hardening:** Deploy `fail2ban` or SSH rate-limiting, keep password auth disabled, and add threshold/correlation rules for repeated `invalid user` SSH failures.
